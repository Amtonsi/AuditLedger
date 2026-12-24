use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::Read,
    path::{Path, PathBuf},
};

const MAX_DEPTH: usize = 3;
const MAX_PACKAGE_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, PartialEq)]
pub struct PackageEvidence {
    pub status: &'static str,
    pub files: BTreeMap<String, Value>,
}

fn read_package(path: &Path) -> std::io::Result<Vec<String>> {
    let file = fs::File::open(path)?;
    let mut bytes = Vec::new();
    file.take(MAX_PACKAGE_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_PACKAGE_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "package.json exceeds the byte limit",
        ));
    }
    let text = String::from_utf8_lossy(&bytes);
    let mut lines = text.lines().map(str::to_owned).collect::<Vec<_>>();
    if text.ends_with('\n') {
        lines.push(String::new());
    }
    Ok(lines)
}

fn collect_directory(
    actual: &Path,
    logical: &str,
    depth: usize,
    visited: &mut BTreeSet<String>,
    evidence: &mut PackageEvidence,
) {
    if !visited.insert(logical.to_ascii_lowercase()) {
        return;
    }
    let entries = match fs::read_dir(actual) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound && depth == 0 => return,
        Err(_) => {
            evidence.status = "unavailable";
            return;
        }
    };
    for entry in entries {
        let Ok(entry) = entry else {
            evidence.status = "unavailable";
            continue;
        };
        let name = entry.file_name().to_string_lossy().into_owned();
        let actual = entry.path();
        let logical = format!("{}\\{name}", logical.trim_end_matches('\\'));
        let Ok(metadata) = fs::symlink_metadata(&actual) else {
            evidence.status = "unavailable";
            continue;
        };
        if metadata.file_type().is_symlink() {
            continue;
        }
        if metadata.is_dir() {
            if depth < MAX_DEPTH {
                collect_directory(&actual, &logical, depth + 1, visited, evidence);
            }
        } else if metadata.is_file() && name.eq_ignore_ascii_case("package.json") {
            if evidence.files.contains_key(&logical.to_ascii_lowercase())
                || evidence
                    .files
                    .keys()
                    .any(|path| path.eq_ignore_ascii_case(&logical))
            {
                continue;
            }
            match read_package(&actual) {
                Ok(lines) => {
                    evidence
                        .files
                        .insert(logical, json!({"status":"complete", "lines":lines}));
                }
                Err(error) => {
                    evidence.status = "unavailable";
                    evidence.files.insert(
                        logical,
                        json!({
                            "status":"unavailable",
                            "reason":if error.kind() == std::io::ErrorKind::PermissionDenied { "access_denied" } else { "read_failed" }
                        }),
                    );
                }
            }
        }
    }
}

pub fn collect_roots(roots: &[(PathBuf, String)]) -> PackageEvidence {
    let mut evidence = PackageEvidence {
        status: "complete",
        files: BTreeMap::new(),
    };
    let mut visited = BTreeSet::new();
    for (actual, logical) in roots {
        collect_directory(actual, logical, 0, &mut visited, &mut evidence);
    }
    evidence
}

pub fn home_fact() -> Value {
    #[cfg(windows)]
    {
        super::native::nodejs_home()
    }
    #[cfg(not(windows))]
    {
        json!({"status":"unavailable", "native":null, "wow64":null})
    }
}

pub fn package_facts(home: &Value) -> Value {
    if home["status"] != "complete" {
        return json!({"status":"unavailable", "files":{}});
    }
    let roots = ["native", "wow64"]
        .into_iter()
        .filter_map(|view| home[view]["value"].as_str())
        .map(|path| {
            let root = path.trim_end_matches('\\');
            (
                PathBuf::from(root).join("node_modules"),
                format!(r"{root}\node_modules"),
            )
        })
        .collect::<Vec<_>>();
    let evidence = collect_roots(&roots);
    json!({"status":evidence.status, "files":evidence.files})
}

pub fn append_facts(snapshot: &mut Value) {
    let home = home_fact();
    let packages = package_facts(&home);
    snapshot["inventory"]["nodejs_home"] = home;
    snapshot["inventory"]["nodejs_packages"] = json!({"status":packages["status"]});
    snapshot["inventory"]["textfilecontent54"] = packages["files"].clone();
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        sync::atomic::{AtomicUsize, Ordering},
    };

    static NEXT: AtomicUsize = AtomicUsize::new(0);

    fn fixture() -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "auditledger-nodejs-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&path).unwrap();
        path
    }

    fn package(path: &std::path::Path) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, b"{\n  \"_id\": \"dompurify@2.4.1\"\n}\n").unwrap();
    }

    #[test]
    fn collector_uses_only_node_roots_depth_zero_through_three_and_deduplicates() {
        let actual = fixture();
        let logical = r"C:\Nodejs\node_modules".to_string();
        for relative in [
            "package.json",
            "one/package.json",
            "one/two/package.json",
            "one/two/three/package.json",
            "one/two/three/four/package.json",
        ] {
            package(&actual.join(relative));
        }
        package(&actual.parent().unwrap().join("outside/package.json"));
        let evidence =
            collect_roots(&[(actual.clone(), logical.clone()), (actual.clone(), logical)]);
        assert_eq!(evidence.status, "complete");
        let mut paths = evidence.files.keys().cloned().collect::<Vec<_>>();
        paths.sort();
        assert_eq!(
            paths,
            vec![
                r"C:\Nodejs\node_modules\one\package.json".to_string(),
                r"C:\Nodejs\node_modules\one\two\package.json".to_string(),
                r"C:\Nodejs\node_modules\one\two\three\package.json".to_string(),
                r"C:\Nodejs\node_modules\package.json".to_string(),
            ]
        );
        assert!(evidence
            .files
            .values()
            .all(|file| file["status"] == "complete"));
        let _ = fs::remove_dir_all(actual);
    }

    #[test]
    fn collector_preserves_read_failures_as_incomplete() {
        let actual = fixture();
        let package_path = actual.join("dompurify/package.json");
        package(&package_path);
        fs::write(&package_path, vec![b'x'; 4 * 1024 * 1024 + 1]).unwrap();
        let evidence = collect_roots(&[(actual.clone(), r"C:\Nodejs\node_modules".into())]);
        assert_eq!(evidence.status, "unavailable");
        assert_eq!(
            evidence.files[r"C:\Nodejs\node_modules\dompurify\package.json"]["status"],
            "unavailable"
        );
        let _ = fs::remove_dir_all(actual);
    }
}
