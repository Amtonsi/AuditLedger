use std::{env, fs, path::PathBuf, process::Command};

fn main() {
    println!("cargo:rerun-if-changed=app.manifest");
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    // Declare the compatibility of the process that reads Windows version
    // resources. Never guess a file version from the host build number.
    let link = |arg: &str| println!("cargo:rustc-link-arg-bin=auditledger-agent={arg}");
    let source = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").unwrap()).join("app.manifest");
    if env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
        link("/MANIFEST:EMBED");
        link(&format!("/MANIFESTINPUT:{}", source.display()));
        return;
    }
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    fs::copy(source, out.join("app.manifest")).expect("stage Windows compatibility manifest");
    // RT_MANIFEST (24), CREATEPROCESS_MANIFEST_RESOURCE_ID (1).
    let version = env!("CARGO_PKG_VERSION");
    let parts = [
        env!("CARGO_PKG_VERSION_MAJOR"),
        env!("CARGO_PKG_VERSION_MINOR"),
        env!("CARGO_PKG_VERSION_PATCH"),
        "0",
    ];
    let fields = parts.join(",");
    let resources = format!(
        r#"1 24 "app.manifest"
1 VERSIONINFO
FILEVERSION {fields}
PRODUCTVERSION {fields}
FILEOS 0x40004
FILETYPE 1
BEGIN
  BLOCK "StringFileInfo"
  BEGIN
    BLOCK "040904B0"
    BEGIN
      VALUE "FileDescription", "AuditLedger Windows Agent\0"
      VALUE "FileVersion", "{version}\0"
      VALUE "ProductName", "AuditLedger\0"
      VALUE "ProductVersion", "{version}\0"
      VALUE "OriginalFilename", "auditledger-agent.exe\0"
    END
  END
  BLOCK "VarFileInfo"
  BEGIN
    VALUE "Translation", 0x0409, 1200
  END
END
"#
    );
    fs::write(out.join("app.rc"), resources).expect("write resource definition");
    println!("cargo:rerun-if-env-changed=WINDRES");
    let compiler = env::var_os("WINDRES").unwrap_or_else(|| "windres".into());
    let result = Command::new(compiler)
        .current_dir(&out)
        .args(["-i", "app.rc", "-O", "coff", "-o", "app.o"])
        .status()
        .expect("MinGW windres is required to embed the Windows compatibility manifest");
    assert!(result.success(), "could not compile Windows manifest");
    link(&out.join("app.o").display().to_string());
}
