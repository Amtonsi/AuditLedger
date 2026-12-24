use std::{ffi::OsString, sync::Mutex};

pub(crate) static ENVIRONMENT: Mutex<()> = Mutex::new(());

pub(crate) struct EnvRestore(Vec<(&'static str, Option<OsString>)>);

impl EnvRestore {
    pub(crate) fn new() -> Self {
        Self(Vec::new())
    }

    pub(crate) fn set(&mut self, name: &'static str, value: impl Into<OsString>) {
        self.0.push((name, std::env::var_os(name)));
        unsafe {
            std::env::set_var(name, value.into());
        }
    }
}

impl Drop for EnvRestore {
    fn drop(&mut self) {
        for (name, value) in self.0.drain(..).rev() {
            if let Some(value) = value {
                unsafe {
                    std::env::set_var(name, value);
                }
            } else {
                unsafe {
                    std::env::remove_var(name);
                }
            }
        }
    }
}
