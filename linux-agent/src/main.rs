fn main() {
    if std::env::args_os().skip(1).eq([std::ffi::OsString::from("--version")]) {
        println!(concat!(env!("CARGO_PKG_NAME"), " [", env!("CARGO_PKG_VERSION"), "]"));
        return;
    }
    auditledger_linux_agent::service::main_entry();
}
