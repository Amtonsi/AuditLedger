use crate::auth::AuthError;
use std::{
    path::PathBuf,
    process::{Command, Stdio},
    sync::Mutex,
    time::{Duration, Instant},
};

pub(crate) const EXAMPLES: &[(&str, &str)] = &[
    (
        "nmap --version",
        "Показывает версию Nmap, установленного на сервере.",
    ),
    ("nmap --help", "Показывает команды, доступные в этом окне."),
    (
        "nmap -sT -p 8080 127.0.0.1",
        "Проверяет TCP-порт веб-сервера AuditLedger на этом компьютере.",
    ),
    (
        "nmap -sT -p 55436 127.0.0.1",
        "Проверяет TCP-порт PostgreSQL из штатной Windows-установки.",
    ),
];

pub(crate) fn run(value: &str) -> Result<String, AuthError> {
    let command = value.split_whitespace().collect::<Vec<_>>().join(" ");
    if command == "nmap --help" {
        return Ok(EXAMPLES
            .iter()
            .map(|(example, meaning)| format!("{example}\n  {meaning}"))
            .collect::<Vec<_>>()
            .join("\n\n"));
    }
    let args = arguments(&command)
        .ok_or_else(|| AuthError::InvalidInput("Выберите одну из команд в примерах.".into()))?;
    let nmap = executable().ok_or_else(|| {
        AuthError::InvalidInput("Nmap не найден в системном каталоге сервера.".into())
    })?;
    static SLOT: Mutex<()> = Mutex::new(());
    let _slot = SLOT.try_lock().map_err(|_| {
        AuthError::InvalidInput("Сервер уже выполняет диагностику Nmap. Повторите попытку.".into())
    })?;
    let mut child = Command::new(&nmap)
        .args(args)
        .current_dir(nmap.parent().unwrap_or_else(|| std::path::Path::new(".")))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|_| AuthError::InvalidInput("Не удалось получить результат Nmap.".into()))?;
    let started = Instant::now();
    let timed_out = loop {
        match child.try_wait() {
            Ok(Some(_)) => break false,
            Ok(None) if started.elapsed() < Duration::from_secs(12) => {
                std::thread::sleep(Duration::from_millis(25))
            }
            Ok(None) => break true,
            Err(_) => break true,
        }
    };
    if timed_out {
        let _ = child.kill();
    }
    let output = child
        .wait_with_output()
        .map_err(|_| AuthError::InvalidInput("Не удалось получить результат Nmap.".into()))?;
    if timed_out {
        return Err(AuthError::InvalidInput(
            "Не удалось получить результат Nmap.".into(),
        ));
    }
    let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&output.stderr));
    let code = output.status.code().unwrap_or(-1);
    Ok(format!("{}\n\nКод завершения: {code}", text.trim())
        .trim_start()
        .to_owned())
}

fn executable() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        let base = std::env::var_os("ProgramFiles")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\Program Files"));
        let x86 = std::env::var_os("ProgramFiles(x86)")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\Program Files (x86)"));
        return [
            base.join("AuditLedger/tools/Nmap/nmap.exe"),
            base.join("Nmap/nmap.exe"),
            x86.join("Nmap/nmap.exe"),
        ]
        .into_iter()
        .find(|path| path.is_file());
    }
    #[cfg(not(windows))]
    {
        let path = PathBuf::from("/usr/bin/nmap");
        path.is_file().then_some(path)
    }
}

fn arguments(command: &str) -> Option<Vec<&'static str>> {
    match command {
        "nmap --version" => Some(vec!["--version"]),
        "nmap -sT -p 8080 127.0.0.1" => Some(vec![
            "-n",
            "-Pn",
            "-sT",
            "-p",
            "8080",
            "--host-timeout",
            "5s",
            "127.0.0.1",
        ]),
        "nmap -sT -p 55436 127.0.0.1" => Some(vec![
            "-n",
            "-Pn",
            "-sT",
            "-p",
            "55436",
            "--host-timeout",
            "5s",
            "127.0.0.1",
        ]),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_example_uses_only_fixed_safe_arguments() {
        assert_eq!(
            arguments("nmap -sT -p 8080 127.0.0.1"),
            Some(vec![
                "-n",
                "-Pn",
                "-sT",
                "-p",
                "8080",
                "--host-timeout",
                "5s",
                "127.0.0.1",
            ])
        );
        assert_eq!(arguments("nmap -sS -p 1-65535 192.0.2.10"), None);
    }
}
