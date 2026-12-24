use std::fmt;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorKind {
    Config,
    Certificate,
    Connect,
    Tls,
    Timeout,
    Network,
    Incomplete,
    Http(u16),
    Unavailable,
    Protocol,
    Collector,
    SnapshotTooLarge,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AgentError {
    pub kind: ErrorKind,
    pub retry_after: u64,
}
impl AgentError {
    pub const fn new(kind: ErrorKind) -> Self {
        Self {
            kind,
            retry_after: 0,
        }
    }
    pub const fn unavailable(retry_after: u64) -> Self {
        Self {
            kind: ErrorKind::Unavailable,
            retry_after,
        }
    }
    pub fn is_temporary(&self) -> bool {
        matches!(
            self.kind,
            ErrorKind::Connect
                | ErrorKind::Timeout
                | ErrorKind::Network
                | ErrorKind::Incomplete
                | ErrorKind::Unavailable
        )
    }
}
impl fmt::Display for AgentError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self.kind {
            ErrorKind::Config => "invalid agent configuration",
            ErrorKind::Certificate => "invalid server CA configuration",
            ErrorKind::Connect => "server connection failed",
            ErrorKind::Tls => "TLS certificate or handshake validation failed",
            ErrorKind::Timeout => "server request timed out",
            ErrorKind::Network => "server network request failed",
            ErrorKind::Incomplete => "incomplete server response",
            ErrorKind::Http(_) => "server returned a permanent HTTP status",
            ErrorKind::Unavailable => "agent channels are temporarily unavailable",
            ErrorKind::Protocol => "invalid agent protocol response",
            ErrorKind::Collector => "Linux inventory collection failed",
            ErrorKind::SnapshotTooLarge => "snapshot exceeds the 32 MiB JSON limit",
        };
        formatter.write_str(text)
    }
}
impl std::error::Error for AgentError {}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_network_and_gateway_failures_are_temporary() {
        for kind in [
            ErrorKind::Connect,
            ErrorKind::Timeout,
            ErrorKind::Network,
            ErrorKind::Incomplete,
            ErrorKind::Unavailable,
        ] {
            assert!(AgentError::new(kind).is_temporary());
        }
        for kind in [
            ErrorKind::Config,
            ErrorKind::Certificate,
            ErrorKind::Tls,
            ErrorKind::Http(401),
            ErrorKind::Protocol,
            ErrorKind::Collector,
        ] {
            assert!(!AgentError::new(kind).is_temporary());
        }
    }
}
