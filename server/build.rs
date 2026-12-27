use std::{
    env, fs,
    path::{Path, PathBuf},
};

fn main() -> std::io::Result<()> {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../migrations");
    // A shared target directory may be used by several checkouts. Keep the
    // watched paths and the generated includes relative to this crate.
    println!("cargo:rerun-if-changed=../migrations");

    let mut entries = Vec::new();
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        let path = entry.path();
        if entry.file_type()?.is_file() && path.extension().is_some_and(|ext| ext == "sql") {
            entries.push(path);
        }
    }
    entries.sort_unstable();
    if entries.is_empty() {
        return Err(std::io::Error::other(
            "No AuditLedger database migrations found",
        ));
    }

    let mut source = String::from("const MIGRATIONS: &[Migration] = &[\n");
    for path in entries {
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| {
                std::io::Error::other("Database migration file names must be valid UTF-8")
            })?;
        source.push_str(&format!(
            "    Migration {{ name: {name:?}, sql: include_str!(concat!(env!(\"CARGO_MANIFEST_DIR\"), \"/../migrations/\", {name:?})) }},\n"
        ));
    }
    source.push_str("];\n");
    let output = PathBuf::from(env::var_os("OUT_DIR").expect("Cargo must set OUT_DIR"));
    fs::write(output.join("migration_manifest.rs"), source)?;
    embed_assets(&output)
}

fn embed_assets(output: &Path) -> std::io::Result<()> {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../auditledger/static");
    println!("cargo:rerun-if-changed=../auditledger/static");

    let mut directories = vec![root.clone()];
    let mut files = Vec::new();
    while let Some(directory) = directories.pop() {
        for entry in fs::read_dir(directory)? {
            let entry = entry?;
            let kind = entry.file_type()?;
            if kind.is_dir() {
                directories.push(entry.path());
            } else if kind.is_file() {
                let path = entry.path();
                let name = path
                    .strip_prefix(&root)
                    .expect("static file under asset root")
                    .to_str()
                    .ok_or_else(|| std::io::Error::other("Asset path is not valid UTF-8"))?
                    .replace('\\', "/");
                files.push(name);
            }
        }
    }
    files.sort_unstable();
    let mut source = String::from("const ASSETS: &[(&str, &[u8])] = &[\n");
    for name in files {
        source.push_str(&format!(
            "    ({name:?}, include_bytes!(concat!(env!(\"CARGO_MANIFEST_DIR\"), \"/../auditledger/static/\", {name:?}))),\n"
        ));
    }
    source.push_str("];\n");
    fs::write(output.join("asset_manifest.rs"), source)
}
