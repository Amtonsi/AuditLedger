use auditledger_linux_agent::config::{Cli, Endpoint, Profile};
use std::net::IpAddr;

const ID: &str = "123e4567-e89b-42d3-a456-426614174000";
const TOKEN: &str = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ";

fn profile_json() -> String {
    format!(
        r#"{{"id":"{ID}","credential":"{TOKEN}","hostname":"linux-01","platform":"linux","fallback_port":8443}}"#
    )
}

#[test]
fn cli_requires_numeric_ip_and_supports_state() {
    let cli = Cli::parse_from(["agent", "192.168.152.1", "--state", "/state"]).unwrap();
    assert_eq!(cli.server, "192.168.152.1".parse::<IpAddr>().unwrap());
    assert_eq!(cli.state.to_string_lossy(), "/state");
    for arguments in [
        vec!["agent", "example.org"],
        vec!["agent", "https://192.168.152.1"],
        vec!["agent", "192.168.152.1/path"],
        vec!["agent"],
    ] {
        assert!(Cli::parse_from(arguments).is_err());
    }
}

#[test]
fn profile_validates_linux_identity_and_fallback() {
    let profile = Profile::from_json(&profile_json()).unwrap();
    assert_eq!(profile.hostname, "linux-01");
    assert_eq!(profile.fallback_port, Some(8443));
    for invalid in [
        profile_json().replace("linux-01", ""),
        profile_json().replace(r#""platform":"linux""#, r#""platform":"windows""#),
        profile_json().replace("8443", "443"),
        profile_json().replace("8443", "0"),
        profile_json().replace(TOKEN, "short"),
    ] {
        assert!(Profile::from_json(&invalid).is_err(), "accepted {invalid}");
    }
}

#[test]
fn endpoint_defaults_to_https_443_and_rejects_fallback_collision() {
    let endpoint = Endpoint::new("192.168.152.1".parse().unwrap());
    assert_eq!(endpoint.port, 443);
    assert!(Endpoint::with_fallback(endpoint.ip, Some(443)).is_err());
    assert_eq!(
        Endpoint::with_fallback(endpoint.ip, Some(8443))
            .unwrap()
            .1
            .unwrap()
            .port,
        8443
    );
}

#[test]
fn debug_and_errors_never_contain_credentials() {
    let profile =
        Profile::from_json(&profile_json().replace("}", r#","server_ca":"synthetic-ca-secret"}"#))
            .unwrap();
    let debug = format!("{profile:?}");
    assert!(!debug.contains(TOKEN));
    assert!(!debug.contains(ID));
    assert!(!debug.contains("synthetic-ca-secret"));
}
