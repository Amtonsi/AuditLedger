use std::{fs::OpenOptions, io::Write as _, path::Path};

use zeroize::Zeroizing;

pub(crate) fn create(path: &Path) -> Result<(), String> {
    let mut key = Zeroizing::new([0u8; 32]);
    getrandom::fill(key.as_mut()).map_err(|_| "Could not generate an encryption key")?;
    write_new_secret(path, key.as_ref())
}

pub(crate) fn write_new_secret(path: &Path, data: &[u8]) -> Result<(), String> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(path)
        .map_err(|error| format!("Could not create key file: {error}"))?;
    file.write_all(data)
        .and_then(|()| file.sync_all())
        .map_err(|error| format!("Could not finish writing the new key file: {error}"))
}
