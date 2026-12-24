use serde_json::Value;

#[derive(Clone, Debug)]
pub(crate) struct Platform {
    pub(crate) family: String,
    pub(crate) release_label: String,
    pub(crate) major: u32,
    pub(crate) minor: u32,
    pub(crate) architecture: String,
    pub(crate) role: String,
}

impl Platform {
    pub(crate) fn product(&self) -> String {
        if self.release_label.is_empty() {
            self.family.clone()
        } else {
            format!("{} Version {}", self.family, self.release_label)
        }
    }
}

fn architecture(value: &str) -> Option<&'static str> {
    Some(match value.trim().to_lowercase().as_str() {
        "x86" | "32-bit" | "32-bit systems" | "32-разрядная" => "x86",
        "x64" | "amd64" | "64-bit" | "x64-based systems" | "64-разрядная" => "x64",
        "arm64" | "arm64-based systems" => "arm64",
        "ia64" | "itanium-based systems" => "ia64",
        _ => return None,
    })
}

fn client_build(major: u32, minor: u32, build: u32) -> Option<(&'static str, &'static str)> {
    Some(match (major, minor, build) {
        (5, 1, 2600) => ("Windows XP", ""),
        (5, 2, 3790) => ("Windows XP Professional x64", ""),
        (6, 1, 7600 | 7601) => ("Windows 7", ""),
        (6, 3, 9600) => ("Windows 8.1", ""),
        (10, 0, 10240) => ("Windows 10", "1507"),
        (10, 0, 10586) => ("Windows 10", "1511"),
        (10, 0, 14393) => ("Windows 10", "1607"),
        (10, 0, 15063) => ("Windows 10", "1703"),
        (10, 0, 16299) => ("Windows 10", "1709"),
        (10, 0, 17134) => ("Windows 10", "1803"),
        (10, 0, 17763) => ("Windows 10", "1809"),
        (10, 0, 18362) => ("Windows 10", "1903"),
        (10, 0, 18363) => ("Windows 10", "1909"),
        (10, 0, 19041) => ("Windows 10", "2004"),
        (10, 0, 19042) => ("Windows 10", "20H2"),
        (10, 0, 19043) => ("Windows 10", "21H1"),
        (10, 0, 19044) => ("Windows 10", "21H2"),
        (10, 0, 19045) => ("Windows 10", "22H2"),
        (10, 0, 22000) => ("Windows 11", "21H2"),
        (10, 0, 22621) => ("Windows 11", "22H2"),
        (10, 0, 22631) => ("Windows 11", "23H2"),
        (10, 0, 26100) => ("Windows 11", "24H2"),
        (10, 0, 26200) => ("Windows 11", "25H2"),
        _ => return None,
    })
}

fn server_build(major: u32, minor: u32, build: u32) -> Option<&'static str> {
    Some(match (major, minor, build) {
        (5, 2, 3790) => "Windows Server 2003",
        (6, 0, 6000 | 6001 | 6002 | 6003) => "Windows Server 2008",
        (6, 1, 7600 | 7601) => "Windows Server 2008 R2",
        (6, 2, 9200) => "Windows Server 2012",
        (6, 3, 9600) => "Windows Server 2012 R2",
        (10, 0, 14393) => "Windows Server 2016",
        (10, 0, 17763) => "Windows Server 2019",
        (10, 0, 20348) => "Windows Server 2022",
        (10, 0, 26100) => "Windows Server 2025",
        _ => return None,
    })
}

fn phrase(haystack: &str, needle: &str) -> bool {
    let haystack = haystack.to_lowercase();
    let needle = needle.to_lowercase();
    haystack.match_indices(&needle).any(|(offset, _)| {
        let before = haystack[..offset].chars().next_back();
        let after = haystack[offset + needle.len()..].chars().next();
        before.is_none_or(|ch| !(ch.is_alphanumeric() || ch == '_'))
            && after.is_none_or(|ch| !(ch.is_alphanumeric() || ch == '_' || ch == '.'))
    })
}

fn clean_caption(value: &str) -> String {
    value
        .replace(['®', '™'], "")
        .replace("(R)", "")
        .replace("(r)", "")
        .replace("(TM)", "")
        .replace("(tm)", "")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

fn reported_client(caption: &str) -> Option<String> {
    let lower = caption.to_lowercase();
    let start = lower.find("windows ")? + 8;
    let tail = &caption[start..];
    let number: String = tail.chars().take_while(char::is_ascii_digit).collect();
    if number.is_empty() || number.starts_with('0') || number.len() > 2 {
        return None;
    }
    let after = &tail[number.len()..];
    if after
        .chars()
        .next()
        .is_some_and(|ch| ch.is_alphanumeric() || ch == '_' || ch == '.')
    {
        return None;
    }
    if start < 8
        || caption[..start - 8]
            .chars()
            .next_back()
            .is_some_and(|ch| ch.is_alphanumeric() || ch == '_')
    {
        return None;
    }
    Some(format!("Windows {number}"))
}

fn reported_server(caption: &str) -> Option<String> {
    for year in [1900..2100].into_iter().flatten() {
        for suffix in ["", " R2"] {
            let candidate = format!("Windows Server {year}{suffix}");
            if phrase(caption, &candidate) {
                return Some(candidate);
            }
        }
    }
    None
}

fn valid_display(value: &str) -> bool {
    let value = value.trim();
    (value.len() == 4 && value.bytes().all(|byte| byte.is_ascii_digit()))
        || (value.len() == 4
            && value.as_bytes()[0..2].iter().all(u8::is_ascii_digit)
            && value.as_bytes()[2] == b'H'
            && matches!(value.as_bytes()[3], b'1' | b'2'))
}

#[allow(clippy::too_many_arguments)]
fn identify(
    release: &str,
    build: &str,
    arch: &str,
    role: &str,
    caption: &str,
    display_version: &str,
) -> Option<Platform> {
    let parts: Vec<&str> = release.split('.').collect();
    if !(parts.len() == 3 || parts.len() == 4)
        || parts
            .iter()
            .any(|part| part.is_empty() || !part.bytes().all(|byte| byte.is_ascii_digit()))
    {
        return None;
    }
    let major = parts[0].parse().ok()?;
    let minor = parts[1].parse().ok()?;
    let number = parts[2].parse().ok()?;
    if build != parts[2] {
        return None;
    }
    let arch = architecture(arch)?.to_owned();
    let caption = clean_caption(caption);
    let (mut family, release_label) = match role {
        "workstation" => {
            let known = client_build(major, minor, number);
            let observed = display_version.trim().to_uppercase();
            let (family, label) = match known {
                Some(value) => (value.0.to_owned(), value.1.to_owned()),
                None if major >= 10 => (
                    reported_client(&caption)?,
                    if valid_display(&observed) {
                        observed
                    } else {
                        String::new()
                    },
                ),
                None => return None,
            };
            if arch == "ia64"
                || ((major, minor) == (5, 1) && arch != "x86")
                || ((major, minor) == (5, 2) && arch != "x64")
                || (major < 10 && arch == "arm64")
                || (family == "Windows 11" && arch == "x86")
            {
                return None;
            }
            (family, label)
        }
        "server" | "domain_controller" => {
            let mut family = match server_build(major, minor, number) {
                Some(value) => value.to_owned(),
                None if major >= 10 => reported_server(&caption)?,
                None => return None,
            };
            if ((major, minor) >= (6, 1) && arch == "x86")
                || ((major, minor) >= (6, 2) && arch == "ia64")
                || arch == "arm64"
            {
                return None;
            }
            if family == "Windows Server 2003" && phrase(&caption, "R2") {
                family += " R2";
            }
            (family, String::new())
        }
        _ => return None,
    };
    if family == "Windows XP Professional x64" {
        family = "Windows XP Professional x64".into();
    }
    let caption_name = if family == "Windows XP Professional x64" {
        "Windows XP"
    } else {
        &family
    };
    if !caption.is_empty() && !phrase(&caption, caption_name) {
        return None;
    }
    if matches!(
        family.as_str(),
        "Windows Server 2008" | "Windows Server 2012"
    ) && phrase(&caption, &format!("{caption_name} R2"))
    {
        return None;
    }
    Some(Platform {
        family,
        release_label,
        major,
        minor,
        architecture: arch,
        role: role.into(),
    })
}

fn integer(report: &Value, name: &str, maximum: u64) -> Option<u64> {
    report
        .get(name)
        .and_then(Value::as_u64)
        .filter(|value| *value <= maximum)
}

pub(crate) fn from_report(report: &Value) -> Option<Platform> {
    let facts = report
        .pointer("/audit/sections/build")
        .filter(|section| {
            matches!(
                section.get("status").and_then(Value::as_str),
                None | Some("collected" | "partial")
            )
        })
        .and_then(|section| section.get("value"))
        .cloned()
        .unwrap_or_else(|| serde_json::json!({}));
    let mut role = report
        .get("role")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let product_type = integer(report, "product_type", 3);
    if product_type == Some(2) && role == "server" {
        role = "domain_controller".into();
    }
    if let Some(kind) = product_type {
        let expected = match kind {
            1 => "workstation",
            2 => "domain_controller",
            3 => "server",
            _ => return None,
        };
        if role != expected {
            return None;
        }
    }
    let release = report.get("release").and_then(Value::as_str).unwrap_or("");
    let build_value = report
        .get("build")
        .filter(|value| value.as_str().is_some_and(|text| !text.is_empty()))
        .or_else(|| facts.get("build"));
    let build = match build_value {
        Some(Value::String(value)) => value.clone(),
        Some(Value::Number(value)) => value.to_string(),
        _ => String::new(),
    };
    if let Some(observed) = facts.get("build") {
        let observed = match observed {
            Value::String(value) => value.clone(),
            Value::Number(value) => value.to_string(),
            _ => return None,
        };
        if observed != build {
            return None;
        }
    }
    let display = report
        .get("display_version")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_uppercase();
    let observed = facts
        .get("display_version")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_uppercase();
    if !display.is_empty() && !observed.is_empty() && display != observed {
        return None;
    }
    identify(
        release,
        &build,
        report
            .get("architecture")
            .and_then(Value::as_str)
            .unwrap_or(""),
        &role,
        report.get("os").and_then(Value::as_str).unwrap_or(""),
        if display.is_empty() {
            &observed
        } else {
            &display
        },
    )
}
