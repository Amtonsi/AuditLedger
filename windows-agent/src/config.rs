use serde::Deserialize;
use std::fmt;
use std::net::IpAddr;
use zeroize::Zeroize;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    pub host: String,
    pub port: u16,
    pub authority: String,
}

impl Endpoint {
    pub fn base_url(&self) -> String {
        if self.port == 443 {
            format!("https://{}", self.authority)
        } else {
            format!("https://{}:{}", self.authority, self.port)
        }
    }
}

#[derive(Deserialize)]
pub struct Profile {
    pub id: String,
    pub credential: String,
    pub hostname: String,
    pub platform: String,
    pub server_ca: String,
    #[serde(default)]
    pub server: Option<String>,
    #[serde(default)]
    pub fallback_port: Option<u16>,
}

impl fmt::Debug for Profile {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Profile")
            .field("id", &self.id)
            .field("credential", &"[redacted]")
            .field("hostname", &self.hostname)
            .field("platform", &self.platform)
            .finish_non_exhaustive()
    }
}

impl Drop for Profile {
    fn drop(&mut self) {
        self.credential.zeroize();
        self.server_ca.zeroize();
    }
}

pub fn parse_endpoint(
    value: &str,
    fallback: Option<u16>,
) -> Result<(Endpoint, Option<Endpoint>), String> {
    let authority = value
        .strip_prefix("https://")
        .ok_or_else(|| "endpoint must use HTTPS".to_string())?;
    if authority.is_empty()
        || authority
            .bytes()
            .any(|byte| matches!(byte, b'/' | b'\\' | b'@' | b'?' | b'#'))
    {
        return Err("endpoint contains an invalid authority".to_string());
    }

    let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
        let closing = bracketed
            .find(']')
            .ok_or_else(|| "unterminated IPv6 address".to_string())?;
        let host = &bracketed[..closing];
        let suffix = &bracketed[closing + 1..];
        let port = if suffix.is_empty() {
            443
        } else {
            parse_port(
                suffix
                    .strip_prefix(':')
                    .ok_or_else(|| "unexpected characters after IPv6 address".to_string())?,
            )?
        };
        (host, port)
    } else {
        match authority.rsplit_once(':') {
            Some((host, port)) => (host, parse_port(port)?),
            None => (authority, 443),
        }
    };

    let address: IpAddr = host
        .parse()
        .map_err(|_| "endpoint host must be a numeric IP address".to_string())?;
    if matches!(fallback, Some(0)) {
        return Err("fallback port must be nonzero".to_string());
    }
    let authority = match address {
        IpAddr::V4(address) => address.to_string(),
        IpAddr::V6(address) => format!("[{}]", address),
    };
    let primary = Endpoint {
        host: address.to_string(),
        port,
        authority: authority.clone(),
    };
    let fallback = match fallback {
        Some(fallback_port) if fallback_port == port => {
            return Err("fallback endpoint collides with primary endpoint".to_string())
        }
        Some(fallback_port) => Some(Endpoint {
            host: address.to_string(),
            port: fallback_port,
            authority,
        }),
        None => None,
    };
    Ok((primary, fallback))
}

fn parse_port(value: &str) -> Result<u16, String> {
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err("invalid endpoint port".to_string());
    }
    match value.parse::<u16>() {
        Ok(0) | Err(_) => Err("invalid endpoint port".to_string()),
        Ok(port) => Ok(port),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_canonical_ipv4_and_distinct_fallback() {
        let (primary, fallback) = parse_endpoint("https://192.168.152.1", Some(8443)).unwrap();
        assert_eq!(primary.base_url(), "https://192.168.152.1");
        assert_eq!(fallback.unwrap().base_url(), "https://192.168.152.1:8443");
    }

    #[test]
    fn rejects_non_https_userinfo_and_ambiguous_ipv4() {
        for value in [
            "http://192.168.152.1",
            "https://user@192.168.152.1",
            "https://192.168.152.01",
            "https://192.168.152.1/path",
            "https://example.org",
        ] {
            assert!(parse_endpoint(value, None).is_err(), "accepted {value}");
        }
    }

    #[test]
    fn accepts_ipv6_only_with_brackets() {
        let (primary, _) = parse_endpoint("https://[fd00::1]:444", None).unwrap();
        assert_eq!(primary.host, "fd00::1");
        assert_eq!(primary.base_url(), "https://[fd00::1]:444");
        assert!(parse_endpoint("https://fd00::1", None).is_err());
    }

    #[test]
    fn rejects_fallback_collision() {
        assert!(parse_endpoint("https://192.168.152.1:8443", Some(8443)).is_err());
        assert!(parse_endpoint("https://192.168.152.1", Some(443)).is_err());
    }
}
