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
    fs::write(out.join("app.rc"), r#"1 24 "app.manifest""#).expect("write resource definition");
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
