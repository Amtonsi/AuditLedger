pub mod basic;
pub mod diagnostic;
#[cfg(windows)]
pub mod full;

use sha2::{Digest, Sha256};
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

const SHA256_CHUNK_BYTES: usize = 64 * 1024;
const MAX_SHA256_FILE_BYTES: u64 = 512 * 1024 * 1024;

pub fn sha256_reader<R: Read>(reader: &mut R) -> Result<String, String> {
    let mut hash = Sha256::new();
    let mut buffer = [0u8; SHA256_CHUNK_BYTES];
    loop {
        let read = reader
            .read(&mut buffer)
            .map_err(|_| "file read failed".to_string())?;
        if read == 0 {
            break;
        }
        hash.update(&buffer[..read]);
    }
    Ok(format!("{:x}", hash.finalize()))
}

pub fn sha256_file(path: &Path) -> Result<String, String> {
    let mut file = std::fs::File::open(path).map_err(|_| "file is unavailable".to_string())?;
    if file
        .metadata()
        .map_err(|_| "file metadata is unavailable".to_string())?
        .len()
        > MAX_SHA256_FILE_BYTES
    {
        return Err("file exceeds the size limit".to_string());
    }
    sha256_reader(&mut file)
}

pub fn pe_architecture<R: Read + Seek>(reader: &mut R) -> Option<&'static str> {
    reader.seek(SeekFrom::Start(0)).ok()?;
    let mut dos = [0u8; 64];
    reader.read_exact(&mut dos).ok()?;
    if &dos[0..2] != b"MZ" {
        return None;
    }

    let pe_offset = u32::from_le_bytes(dos[60..64].try_into().ok()?);
    reader.seek(SeekFrom::Start(u64::from(pe_offset))).ok()?;
    let mut coff = [0u8; 24];
    reader.read_exact(&mut coff).ok()?;
    if &coff[0..4] != b"PE\0\0" {
        return None;
    }

    let machine = u16::from_le_bytes(coff[4..6].try_into().ok()?);
    let optional_size = usize::from(u16::from_le_bytes(coff[20..22].try_into().ok()?));
    if optional_size < 2 {
        return None;
    }
    let mut optional = vec![0u8; optional_size];
    reader.read_exact(&mut optional).ok()?;
    let magic = u16::from_le_bytes(optional[0..2].try_into().ok()?);

    let (architecture, cli_offset) = match (machine, magic) {
        (0x14c, 0x10b) => ("x86", 208usize),
        (0x8664, 0x20b) => ("x64", 224usize),
        (0xaa64, 0x20b) => ("arm64", 224usize),
        _ => return None,
    };
    if optional.len() >= cli_offset + 4
        && u32::from_le_bytes(optional[cli_offset..cli_offset + 4].try_into().ok()?) != 0
    {
        return None;
    }
    Some(architecture)
}

pub fn service_binary_path(command: &str) -> Option<String> {
    let command = command.trim_start();
    let has_exe_extension = |path: &str| {
        path.len() >= 4 && path.as_bytes()[path.len() - 4..].eq_ignore_ascii_case(b".exe")
    };

    if let Some(quoted) = command.strip_prefix("\\\"") {
        let end = quoted.find("\\\"")?;
        let path = &quoted[..end + 1];
        let executable = path.strip_suffix('\\')?;
        if !has_exe_extension(executable) {
            return None;
        }
        return Some(path.to_string());
    }
    if let Some(quoted) = command.strip_prefix('"') {
        let end = quoted.find('"')?;
        let path = &quoted[..end];
        if !has_exe_extension(path) {
            return None;
        }
        return Some(path.to_string());
    }

    let lowercase = command.to_ascii_lowercase();
    let end = lowercase.find(".exe")? + 4;
    if command[end..]
        .chars()
        .next()
        .map_or(false, |character| !character.is_whitespace())
    {
        return None;
    }
    Some(command[..end].to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::Digest;
    use std::io::Cursor;

    fn pe(machine: u16, magic: u16, optional_size: u16, cli_rva: u32) -> Vec<u8> {
        let mut bytes = vec![0u8; 512];
        bytes[0..2].copy_from_slice(b"MZ");
        bytes[60..64].copy_from_slice(&128u32.to_le_bytes());
        bytes[128..132].copy_from_slice(b"PE\0\0");
        bytes[132..134].copy_from_slice(&machine.to_le_bytes());
        bytes[148..150].copy_from_slice(&optional_size.to_le_bytes());
        bytes[152..154].copy_from_slice(&magic.to_le_bytes());
        let cli_offset = 152 + if magic == 0x10b { 208 } else { 224 };
        bytes[cli_offset..cli_offset + 4].copy_from_slice(&cli_rva.to_le_bytes());
        bytes
    }

    #[test]
    fn identifies_native_pe_architectures() {
        assert_eq!(
            pe_architecture(&mut Cursor::new(pe(0x14c, 0x10b, 224, 0))),
            Some("x86")
        );
        assert_eq!(
            pe_architecture(&mut Cursor::new(pe(0x8664, 0x20b, 240, 0))),
            Some("x64")
        );
        assert_eq!(
            pe_architecture(&mut Cursor::new(pe(0xaa64, 0x20b, 240, 0))),
            Some("arm64")
        );
    }

    #[test]
    fn excludes_managed_only_and_malformed_images() {
        assert_eq!(
            pe_architecture(&mut Cursor::new(pe(0x14c, 0x10b, 224, 1))),
            None
        );
        assert_eq!(
            pe_architecture(&mut Cursor::new(b"not a pe".to_vec())),
            None
        );
        let mut short_optional = pe(0x14c, 0x10b, 96, 0);
        short_optional.truncate(250);
        assert_eq!(
            pe_architecture(&mut Cursor::new(short_optional)),
            Some("x86")
        );
    }

    #[test]
    fn pe_import_directories_are_not_loaded_for_architecture_detection() {
        let mut image = pe(0x8664, 0x20b, 240, 0);
        let import_directory = 152 + 120;
        image[import_directory..import_directory + 4].copy_from_slice(&0x4000u32.to_le_bytes());
        image[import_directory + 4..import_directory + 8].copy_from_slice(&0x200u32.to_le_bytes());

        struct HeaderOnly {
            cursor: Cursor<Vec<u8>>,
            bytes_read: usize,
        }
        impl Read for HeaderOnly {
            fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
                let read = self.cursor.read(buffer)?;
                self.bytes_read += read;
                Ok(read)
            }
        }
        impl Seek for HeaderOnly {
            fn seek(&mut self, position: SeekFrom) -> std::io::Result<u64> {
                self.cursor.seek(position)
            }
        }

        let mut reader = HeaderOnly {
            cursor: Cursor::new(image),
            bytes_read: 0,
        };
        assert_eq!(pe_architecture(&mut reader), Some("x64"));
        assert_eq!(reader.bytes_read, 64 + 24 + 240);
        assert_eq!(reader.cursor.position(), 152 + 240);
    }

    #[test]
    fn sha256_reader_streams_large_input_in_bounded_chunks() {
        struct MeasuredReader {
            cursor: Cursor<Vec<u8>>,
            largest_request: usize,
            calls: usize,
        }
        impl Read for MeasuredReader {
            fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
                self.largest_request = self.largest_request.max(buffer.len());
                self.calls += 1;
                self.cursor.read(buffer)
            }
        }

        let bytes = (0..(1024 * 1024 + 17))
            .map(|index| (index % 251) as u8)
            .collect::<Vec<_>>();
        let expected = format!("{:x}", sha2::Sha256::digest(&bytes));
        let mut reader = MeasuredReader {
            cursor: Cursor::new(bytes),
            largest_request: 0,
            calls: 0,
        };
        assert_eq!(sha256_reader(&mut reader).unwrap(), expected);
        assert!(reader.largest_request <= 64 * 1024);
        assert!(reader.calls > 16);
    }

    #[test]
    fn extracts_service_binary_without_arguments() {
        assert_eq!(
            service_binary_path(r#"  \"C:\Program Files\Agent\agent.exe\" -service"#).as_deref(),
            Some(r#"C:\Program Files\Agent\agent.exe\"#)
        );
        assert_eq!(
            service_binary_path(r#"C:\Windows\system32\svchost.exe -k netsvcs"#).as_deref(),
            Some(r#"C:\Windows\system32\svchost.exe"#)
        );
        assert_eq!(
            service_binary_path(r#"C:\Windows\system32\cmd.exe /c echo.exe"#).as_deref(),
            Some(r#"C:\Windows\system32\cmd.exe"#)
        );
        assert_eq!(service_binary_path("rundll32.dll example"), None);
    }
}
