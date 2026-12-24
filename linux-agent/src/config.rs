use crate::error::{AgentError, ErrorKind};
use serde::Deserialize;
use std::fmt;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use zeroize::Zeroize;

#[derive(Deserialize)]
pub struct Profile {
    pub id: String,
    pub credential: String,
    pub hostname: String,
    pub platform: String,
    #[serde(default)]
    pub fallback_port: Option<u16>,
    #[serde(default)]
    pub server_ca: Option<String>,
}

impl Profile {
    pub fn load(state: &Path) -> Result<Self, AgentError> {
        let raw = std::fs::read(state.join("agent.json"))
            .map_err(|_| AgentError::new(ErrorKind::Config))?;
        let text = String::from_utf8(raw).map_err(|_| AgentError::new(ErrorKind::Config))?;
        Self::from_json(&text)
    }

    pub fn from_json(text: &str) -> Result<Self, AgentError> {
        let mut profile: Self =
            serde_json::from_str(text).map_err(|_| AgentError::new(ErrorKind::Config))?;
        profile.id =
            canonical_uuid(&profile.id).ok_or_else(|| AgentError::new(ErrorKind::Config))?;
        let valid_token = profile.credential.len() == 43
            && profile
                .credential
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'));
        let valid_hostname = !profile.hostname.trim().is_empty()
            && profile.hostname.len() <= 255
            && !profile.hostname.chars().any(char::is_control);
        if !valid_token
            || !valid_hostname
            || profile.platform != "linux"
            || matches!(profile.fallback_port, Some(0 | 443))
        {
            return Err(AgentError::new(ErrorKind::Config));
        }
        Ok(profile)
    }

    pub(crate) fn authorization(&self) -> String {
        format!("Bearer {}.{}", self.id, self.credential)
    }
}

impl fmt::Debug for Profile {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Profile")
            .field("id", &"[redacted]")
            .field("credential", &"[redacted]")
            .field("hostname", &self.hostname)
            .field("platform", &self.platform)
            .field("fallback_port", &self.fallback_port)
            .field("server_ca", &self.server_ca.as_ref().map(|_| "[redacted]"))
            .finish()
    }
}

impl Drop for Profile {
    fn drop(&mut self) {
        self.credential.zeroize();
        if let Some(ca) = &mut self.server_ca {
            ca.zeroize();
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Endpoint {
    pub ip: IpAddr,
    pub port: u16,
}
impl Endpoint {
    pub fn new(ip: IpAddr) -> Self {
        Self { ip, port: 443 }
    }
    pub fn with_port(ip: IpAddr, port: u16) -> Self {
        Self { ip, port }
    }
    pub fn with_fallback(
        ip: IpAddr,
        fallback_port: Option<u16>,
    ) -> Result<(Self, Option<Self>), AgentError> {
        if matches!(fallback_port, Some(0 | 443)) {
            return Err(AgentError::new(ErrorKind::Config));
        }
        Ok((
            Self::new(ip),
            fallback_port.map(|port| Self::with_port(ip, port)),
        ))
    }
    pub fn authority(&self) -> String {
        let host = match self.ip {
            IpAddr::V4(ip) => ip.to_string(),
            IpAddr::V6(ip) => format!("[{ip}]"),
        };
        if self.port == 443 {
            host
        } else {
            format!("{host}:{}", self.port)
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct Cli {
    pub server: IpAddr,
    pub state: PathBuf,
}
impl Cli {
    pub fn parse_from<I, S>(arguments: I) -> Result<Self, AgentError>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let mut arguments = arguments.into_iter().map(Into::into).skip(1);
        let mut server = None;
        let mut state = None;
        while let Some(argument) = arguments.next() {
            if argument == "--state" {
                if state.is_some() {
                    return Err(AgentError::new(ErrorKind::Config));
                }
                state = Some(PathBuf::from(
                    arguments
                        .next()
                        .ok_or_else(|| AgentError::new(ErrorKind::Config))?,
                ));
            } else if server.is_none() {
                server = Some(
                    argument
                        .parse::<IpAddr>()
                        .map_err(|_| AgentError::new(ErrorKind::Config))?,
                );
            } else {
                return Err(AgentError::new(ErrorKind::Config));
            }
        }
        Ok(Self {
            server: server.ok_or_else(|| AgentError::new(ErrorKind::Config))?,
            state: state.unwrap_or_else(default_state),
        })
    }
}

fn default_state() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|path| path.parent().map(Path::to_path_buf))
        .unwrap_or_else(|| PathBuf::from("."))
}

pub(crate) fn canonical_uuid(value: &str) -> Option<String> {
    if value.len() != 36 {
        return None;
    }
    let mut normalized = String::with_capacity(36);
    for (index, byte) in value.bytes().enumerate() {
        if matches!(index, 8 | 13 | 18 | 23) {
            if byte != b'-' {
                return None;
            }
            normalized.push('-');
        } else if byte.is_ascii_hexdigit() {
            normalized.push(char::from(byte.to_ascii_lowercase()));
        } else {
            return None;
        }
    }
    Some(normalized)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn uuid_is_canonicalized_and_path_injection_is_rejected() {
        assert_eq!(
            canonical_uuid("123E4567-E89B-42D3-A456-426614174000").as_deref(),
            Some("123e4567-e89b-42d3-a456-426614174000")
        );
        assert!(canonical_uuid("123e4567-e89b-42d3-a456-426614174000/extra").is_none());
        assert!(canonical_uuid("not-a-uuid").is_none());
    }
    #[test]
    fn cli_accepts_state_before_server() {
        let cli = Cli::parse_from(["agent", "--state", "/srv/state", "fd00::1"]).unwrap();
        assert_eq!(cli.server, "fd00::1".parse::<IpAddr>().unwrap());
        assert_eq!(cli.state, PathBuf::from("/srv/state"));
    }
}
