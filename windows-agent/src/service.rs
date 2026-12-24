use crate::config::{Endpoint, Profile};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceState {
    Stopped,
    StartPending,
    Running,
    StopPending,
    Failed(u32),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WaitOutcome {
    Elapsed,
    StopRequested,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CollectionError {
    Temporary,
    Permanent,
}

pub const CONTINUATION_DELAY_SECONDS: u64 = 1;

pub trait ServiceBoundary {
    fn set_state(&mut self, state: ServiceState);
    fn reset(&mut self);
    fn wait(&mut self, seconds: u32) -> WaitOutcome;
    fn collect(&mut self) -> Result<usize, CollectionError>;
    fn stop_requested(&self) -> bool;
    fn request_stop(&mut self);
    fn close(&mut self);
}

pub struct ServiceRuntime<B: ServiceBoundary> {
    boundary: B,
    state: ServiceState,
}

impl<B: ServiceBoundary> ServiceRuntime<B> {
    pub fn new(boundary: B) -> Self {
        Self {
            boundary,
            state: ServiceState::Stopped,
        }
    }

    pub fn start(&mut self) -> Result<(), String> {
        if self.state != ServiceState::Stopped {
            return Err("service is already active".to_string());
        }
        self.boundary.reset();
        self.state = ServiceState::StartPending;
        self.boundary.set_state(self.state);
        self.state = ServiceState::Running;
        self.boundary.set_state(self.state);
        loop {
            if let Err(error) = self.boundary.collect() {
                if self.boundary.stop_requested() {
                    break;
                }
                match error {
                    CollectionError::Temporary => {
                        if self.boundary.wait(POLL_DELAY_SECONDS) == WaitOutcome::StopRequested {
                            self.state = ServiceState::StopPending;
                            self.boundary.set_state(self.state);
                            break;
                        }
                        continue;
                    }
                    CollectionError::Permanent => {
                        self.state = ServiceState::Failed(1);
                        self.boundary.set_state(self.state);
                        self.boundary.close();
                        return Err("collection failed".to_string());
                    }
                }
            }
            if self.boundary.stop_requested() {
                break;
            }
            if self.boundary.wait(POLL_DELAY_SECONDS) == WaitOutcome::StopRequested {
                self.state = ServiceState::StopPending;
                self.boundary.set_state(self.state);
                break;
            }
            if self.boundary.stop_requested() {
                break;
            }
        }
        self.state = ServiceState::Stopped;
        self.boundary.set_state(self.state);
        self.boundary.close();
        Ok(())
    }

    pub fn stop(&mut self) {
        self.state = ServiceState::StopPending;
        self.boundary.set_state(self.state);
        self.boundary.request_stop();
    }

    pub fn state(&self) -> ServiceState {
        self.state
    }
}

fn classify_collection_error(kind: crate::https::ClientErrorKind) -> CollectionError {
    match kind {
        crate::https::ClientErrorKind::Connect
        | crate::https::ClientErrorKind::Request
        | crate::https::ClientErrorKind::Tls
        | crate::https::ClientErrorKind::Http
        | crate::https::ClientErrorKind::Response => CollectionError::Temporary,
        crate::https::ClientErrorKind::Certificate => CollectionError::Permanent,
    }
}

pub const POLL_DELAY_SECONDS: u32 = 12;
pub const COLLECTION_STOP_BOUND_SECONDS: u32 = 125 * 60;

fn profile_argument(arguments: &[String]) -> Option<&str> {
    if arguments.len() == 3
        && arguments[0] == "service"
        && arguments[1] == "--profile"
        && !arguments[2].is_empty()
    {
        Some(arguments[2].as_str())
    } else {
        None
    }
}

fn status_parts(state: ServiceState) -> (u32, u32, u32) {
    match state {
        ServiceState::Stopped | ServiceState::Failed(_) => (0, 0, 0),
        ServiceState::StartPending => (30000, 1, 1),
        ServiceState::Running => (0, 0, 1),
        ServiceState::StopPending => (COLLECTION_STOP_BOUND_SECONDS * 1000, 2, 1),
    }
}

#[cfg(windows)]
static STOP_EVENT: std::sync::atomic::AtomicIsize = std::sync::atomic::AtomicIsize::new(0);
#[cfg(windows)]
static STATUS_HANDLE: std::sync::atomic::AtomicIsize = std::sync::atomic::AtomicIsize::new(0);

#[cfg(windows)]
fn set_scm_state(state: ServiceState) {
    use windows::Win32::System::Services::{
        SetServiceStatus, SERVICE_RUNNING, SERVICE_START_PENDING, SERVICE_STATUS, SERVICE_STOPPED,
        SERVICE_STOP_PENDING, SERVICE_WIN32_OWN_PROCESS,
    };
    let handle = STATUS_HANDLE.load(std::sync::atomic::Ordering::SeqCst);
    if handle == 0 {
        return;
    }
    let (current, exit) = match state {
        ServiceState::Stopped => (SERVICE_STOPPED, 0),
        ServiceState::StartPending => (SERVICE_START_PENDING, 0),
        ServiceState::Running => (SERVICE_RUNNING, 0),
        ServiceState::StopPending => (SERVICE_STOP_PENDING, 0),
        ServiceState::Failed(code) => (SERVICE_STOPPED, code),
    };
    let (wait_hint, checkpoint, accepted) = status_parts(state);
    let status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: current,
        dwControlsAccepted: accepted,
        dwWin32ExitCode: exit,
        dwServiceSpecificExitCode: 0,
        dwCheckPoint: checkpoint,
        dwWaitHint: wait_hint,
    };
    unsafe {
        let handle = windows::Win32::System::Services::SERVICE_STATUS_HANDLE(
            handle as *mut core::ffi::c_void,
        );
        let _ = SetServiceStatus(handle, &status);
    }
}

#[cfg(windows)]
fn stop_event() -> windows::Win32::Foundation::HANDLE {
    windows::Win32::Foundation::HANDLE(
        STOP_EVENT.load(std::sync::atomic::Ordering::SeqCst) as *mut core::ffi::c_void
    )
}

#[cfg(windows)]
unsafe extern "system" fn service_control(control: u32) {
    use windows::Win32::System::Services::SERVICE_CONTROL_STOP;
    if control == SERVICE_CONTROL_STOP {
        set_scm_state(ServiceState::StopPending);
        let _ = unsafe { windows::Win32::System::Threading::SetEvent(stop_event()) };
    }
}

struct ScmBoundary<'a> {
    profile: &'a Profile,
    primary: &'a Endpoint,
    fallback: Option<Endpoint>,
    diagnostics: crate::diagnostic::DiagnosticWriter,
}

impl ServiceBoundary for ScmBoundary<'_> {
    fn set_state(&mut self, state: ServiceState) {
        set_scm_state(state);
    }

    fn reset(&mut self) {
        unsafe {
            let _ = windows::Win32::System::Threading::ResetEvent(stop_event());
        }
    }

    fn wait(&mut self, seconds: u32) -> WaitOutcome {
        unsafe {
            match windows::Win32::System::Threading::WaitForSingleObject(
                stop_event(),
                seconds * 1000,
            ) {
                windows::Win32::Foundation::WAIT_OBJECT_0 => WaitOutcome::StopRequested,
                _ => WaitOutcome::Elapsed,
            }
        }
    }

    fn collect(&mut self) -> Result<usize, CollectionError> {
        crate::production::run_native_with_diagnostics(
            self.profile,
            self.primary,
            self.fallback.clone(),
            true,
            &mut self.diagnostics,
        )
        .map(|outcome| outcome.passes)
        .map_err(|error| classify_collection_error(error.kind))
    }

    fn stop_requested(&self) -> bool {
        unsafe {
            windows::Win32::System::Threading::WaitForSingleObject(stop_event(), 0)
                == windows::Win32::Foundation::WAIT_OBJECT_0
        }
    }

    fn request_stop(&mut self) {
        unsafe {
            let _ = windows::Win32::System::Threading::SetEvent(stop_event());
        }
    }

    fn close(&mut self) {
        STOP_EVENT.store(0, std::sync::atomic::Ordering::SeqCst);
    }
}

#[cfg(windows)]
unsafe extern "system" fn service_main(_arguments: u32, _vectors: *mut windows::core::PWSTR) {
    use windows::Win32::System::Services::RegisterServiceCtrlHandlerW;
    let event =
        match unsafe { windows::Win32::System::Threading::CreateEventW(None, true, false, None) } {
            Ok(event) => event,
            Err(_) => return,
        };
    STOP_EVENT.store(event.0 as isize, std::sync::atomic::Ordering::SeqCst);
    let handle = match unsafe {
        RegisterServiceCtrlHandlerW(windows::core::w!("AuditLedgerAgent"), Some(service_control))
    } {
        Ok(handle) => handle,
        Err(_) => {
            let _ = unsafe { windows::Win32::Foundation::CloseHandle(event) };
            return;
        }
    };
    STATUS_HANDLE.store(handle.0 as isize, std::sync::atomic::Ordering::SeqCst);
    let profile_path = service_profile_path();
    let profile_json = std::fs::read_to_string(&profile_path);
    let profile = profile_json
        .ok()
        .and_then(|json| serde_json::from_str::<Profile>(&json).ok());
    let endpoints = profile
        .as_ref()
        .and_then(|profile| profile.server.as_deref())
        .and_then(|server| {
            crate::config::parse_endpoint(
                server,
                profile.as_ref().and_then(|profile| profile.fallback_port),
            )
            .ok()
        });
    let result = match (profile.as_ref(), endpoints.as_ref()) {
        (Some(profile), Some((primary, fallback))) => {
            let agent_directory = profile_path
                .parent()
                .unwrap_or_else(|| std::path::Path::new(r"C:\ProgramData\AuditLedgerAgent"));
            let mut runtime = ServiceRuntime::new(ScmBoundary {
                profile,
                primary,
                fallback: fallback.clone(),
                diagnostics: crate::diagnostic::DiagnosticWriter::new(agent_directory),
            });
            runtime.start()
        }
        _ => Err("invalid service profile".to_string()),
    };
    if result.is_err() {
        set_scm_state(ServiceState::Failed(1));
    } else {
        set_scm_state(ServiceState::Stopped);
    }
    let _ = unsafe { windows::Win32::Foundation::CloseHandle(event) };
    STATUS_HANDLE.store(0, std::sync::atomic::Ordering::SeqCst);
}

#[cfg(windows)]
fn service_profile_path() -> std::path::PathBuf {
    let arguments = std::env::args().skip(1).collect::<Vec<_>>();
    profile_argument(&arguments)
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from(r"C:\ProgramData\AuditLedgerAgent\agent.json"))
}

#[cfg(windows)]
pub fn run(
    _profile: &Profile,
    _primary: &Endpoint,
    _fallback: Option<Endpoint>,
) -> Result<(), String> {
    use windows::Win32::System::Services::{StartServiceCtrlDispatcherW, SERVICE_TABLE_ENTRYW};
    let mut name = "AuditLedgerAgent"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect::<Vec<u16>>();
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: windows::core::PWSTR(name.as_mut_ptr()),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW::default(),
    ];
    unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) }
        .map_err(|_| "service dispatcher failed".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::https::ClientErrorKind;
    use std::collections::VecDeque;

    struct FakeBoundary {
        states: Vec<ServiceState>,
        waits: VecDeque<WaitOutcome>,
        outcomes: VecDeque<Result<usize, CollectionError>>,
        active: usize,
        closes: usize,
        stop: bool,
        stop_after_collect: bool,
        resets: usize,
    }

    impl FakeBoundary {
        fn new(waits: Vec<WaitOutcome>, outcomes: Vec<Result<usize, CollectionError>>) -> Self {
            Self {
                states: Vec::new(),
                waits: waits.into(),
                outcomes: outcomes.into(),
                active: 0,
                closes: 0,
                stop: false,
                stop_after_collect: false,
                resets: 0,
            }
        }
    }

    impl ServiceBoundary for FakeBoundary {
        fn set_state(&mut self, state: ServiceState) {
            self.states.push(state);
        }
        fn reset(&mut self) {
            self.stop = false;
            self.resets += 1;
        }
        fn wait(&mut self, _seconds: u32) -> WaitOutcome {
            self.waits.pop_front().unwrap_or(WaitOutcome::StopRequested)
        }
        fn collect(&mut self) -> Result<usize, CollectionError> {
            self.active += 1;
            if self.stop_after_collect {
                self.stop = true;
            }
            self.outcomes.pop_front().unwrap_or(Ok(0))
        }
        fn stop_requested(&self) -> bool {
            self.stop
        }
        fn request_stop(&mut self) {
            self.stop = true;
        }
        fn close(&mut self) {
            self.closes += 1;
        }
    }

    #[test]
    fn start_polls_once_and_closes_without_a_second_active_collection() {
        let boundary = FakeBoundary::new(vec![WaitOutcome::StopRequested], vec![Ok(0)]);
        let mut runtime = ServiceRuntime::new(boundary);
        runtime.start().unwrap();
        assert_eq!(runtime.state(), ServiceState::Stopped);
        let boundary = runtime.boundary;
        assert_eq!(boundary.active, 1);
        assert_eq!(boundary.closes, 1);
        assert_eq!(
            boundary.states,
            vec![
                ServiceState::StartPending,
                ServiceState::Running,
                ServiceState::StopPending,
                ServiceState::Stopped
            ]
        );
    }

    #[test]
    fn duplicate_start_is_rejected_without_starting_another_poll() {
        let boundary = FakeBoundary::new(vec![WaitOutcome::StopRequested], vec![Ok(0)]);
        let mut runtime = ServiceRuntime::new(boundary);
        runtime.start().unwrap();
        assert_eq!(runtime.boundary.active, 1);
        runtime.state = ServiceState::Running;
        assert!(runtime.start().is_err());
        assert_eq!(runtime.boundary.active, 1);
    }

    #[test]
    fn stop_during_delay_wakes_and_finishes_resources() {
        let boundary = FakeBoundary::new(vec![WaitOutcome::StopRequested], vec![Ok(0)]);
        let mut runtime = ServiceRuntime::new(boundary);
        runtime.start().unwrap();
        assert_eq!(runtime.state(), ServiceState::Stopped);
        assert_eq!(runtime.boundary.closes, 1);
    }

    #[test]
    fn stop_during_active_collection_finishes_protocol_without_another_poll() {
        let boundary = FakeBoundary::new(vec![], vec![Ok(1)]);
        let mut runtime = ServiceRuntime::new(boundary);
        runtime.boundary.stop_after_collect = true;
        runtime.start().unwrap();
        assert_eq!(runtime.state(), ServiceState::Stopped);
        assert_eq!(runtime.boundary.active, 1);
        assert_eq!(runtime.boundary.waits.len(), 0);
        assert_eq!(runtime.boundary.closes, 1);
    }

    #[test]
    fn restart_after_stop_resets_event_and_resources() {
        let boundary = FakeBoundary::new(
            vec![WaitOutcome::StopRequested, WaitOutcome::StopRequested],
            vec![Ok(0), Ok(0)],
        );
        let mut runtime = ServiceRuntime::new(boundary);
        runtime.start().unwrap();
        runtime.start().unwrap();
        assert_eq!(runtime.state(), ServiceState::Stopped);
        assert_eq!(runtime.boundary.active, 2);
        assert_eq!(runtime.boundary.closes, 2);
        assert_eq!(runtime.boundary.resets, 2);
    }

    #[test]
    fn profile_parser_returns_the_third_argument() {
        let arguments = vec![
            "service".to_string(),
            "--profile".to_string(),
            r"C:\ProgramData\AuditLedgerAgent\agent.json".to_string(),
        ];
        assert_eq!(
            profile_argument(&arguments),
            Some(r"C:\ProgramData\AuditLedgerAgent\agent.json")
        );
        assert_eq!(profile_argument(&arguments[..2]), None);
        assert_eq!(profile_argument(&arguments[..1]), None);
    }

    #[test]
    fn temporary_collection_errors_wait_and_retry_without_terminal_failure() {
        let boundary = FakeBoundary::new(
            vec![WaitOutcome::Elapsed, WaitOutcome::StopRequested],
            vec![Err(CollectionError::Temporary), Ok(0)],
        );
        let mut runtime = ServiceRuntime::new(boundary);
        runtime.start().unwrap();
        assert_eq!(runtime.state(), ServiceState::Stopped);
        assert_eq!(runtime.boundary.active, 2);
        assert!(!runtime.boundary.states.contains(&ServiceState::Failed(1)));
        assert_eq!(runtime.boundary.closes, 1);
    }

    #[test]
    fn stop_during_active_error_is_graceful_and_closes_resources() {
        let boundary = FakeBoundary::new(
            vec![WaitOutcome::Elapsed],
            vec![Err(CollectionError::Permanent)],
        );
        let mut runtime = ServiceRuntime::new(boundary);
        runtime.boundary.stop_after_collect = true;
        runtime.start().unwrap();
        assert_eq!(runtime.state(), ServiceState::Stopped);
        assert_eq!(runtime.boundary.active, 1);
        assert_eq!(runtime.boundary.closes, 1);
        assert!(!runtime.boundary.states.contains(&ServiceState::Failed(1)));
    }

    #[test]
    fn delay_and_scm_status_fields_follow_the_bounded_lifecycle() {
        assert_eq!(POLL_DELAY_SECONDS, 12);
        assert_eq!(CONTINUATION_DELAY_SECONDS, 1);
        let (hint, checkpoint, accepted) = status_parts(ServiceState::StopPending);
        assert_eq!(hint, COLLECTION_STOP_BOUND_SECONDS * 1000);
        assert!(checkpoint > 0);
        assert_eq!(accepted, 1);
        assert_eq!(status_parts(ServiceState::Running), (0, 0, 1));
        assert_eq!(status_parts(ServiceState::Stopped), (0, 0, 0));
    }

    #[test]
    fn response_errors_are_temporary_and_certificate_errors_are_permanent() {
        assert_eq!(
            classify_collection_error(ClientErrorKind::Response),
            CollectionError::Temporary
        );
        assert_eq!(
            classify_collection_error(ClientErrorKind::Certificate),
            CollectionError::Permanent
        );
    }

    #[test]
    fn collection_error_is_terminal_and_closes_resources() {
        let boundary = FakeBoundary::new(vec![], vec![Err(CollectionError::Permanent)]);
        let mut runtime = ServiceRuntime::new(boundary);
        assert!(runtime.start().is_err());
        assert_eq!(runtime.state(), ServiceState::Failed(1));
        assert_eq!(runtime.boundary.closes, 1);
        assert!(!format!("{:?}", runtime.state()).contains("synthetic-secret"));
    }
}
