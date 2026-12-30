use anyhow::{bail, Result};
use colored::Colorize;
use nix::unistd::geteuid;
use std::ffi::{CString, OsString};
use std::os::unix::ffi::OsStrExt;

pub fn is_root() -> bool {
    geteuid().is_root()
}

pub fn needs_elevation(args: &[OsString]) -> bool {
    let Some(action) = args.get(1).and_then(|value| value.to_str()) else {
        return false;
    };
    matches!(
        action,
        "-i" | "-u"
            | "-ua"
            | "--update-all"
            | "-cc"
            | "--clear-cache"
            | "-clean"
            | "--clean"
            | "-irb"
            | "--install-root-biometric"
            | "-rrb"
            | "--remove-root-biometric"
    )
}

pub fn elevate(args: &[OsString]) -> Result<()> {
    println!(
        "{}",
        "-> Root privileges required. Elevating with sudo...".yellow()
    );
    let exe = std::env::current_exe()?;
    let mut argv = vec![CString::new("sudo")?, CString::new("sudo")?];
    argv.push(CString::new(exe.as_os_str().as_bytes())?);
    for arg in args.iter().skip(1) {
        argv.push(CString::new(arg.as_os_str().as_bytes())?);
    }
    let mut pointers: Vec<*const libc::c_char> = argv.iter().map(|arg| arg.as_ptr()).collect();
    pointers.push(std::ptr::null());
    let program = CString::new("sudo")?;
    unsafe {
        libc::execvp(program.as_ptr(), pointers.as_ptr());
    }
    let error = std::io::Error::last_os_error();
    bail!("Failed to elevate privileges with sudo: {error}");
}
