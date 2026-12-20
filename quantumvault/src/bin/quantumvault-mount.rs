use std::{
    env,
    error::Error,
    io::{self, Write},
    path::Path,
    process::ExitCode,
    sync::{Arc, Mutex, atomic::Ordering},
};

use quantumvault::{
    filesystem::{backing_store::EncryptedBackingStore, encrypted::EncryptedQuantumVaultFs},
    vault::VaultSession,
};
use zeroize::Zeroize;

fn password(prompt: &str) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let value = rpassword::prompt_password(prompt)?;
    Ok(value.into_bytes())
}

fn finish_mount(
    mount_result: io::Result<()>,
    shutdown_completed: bool,
    shutdown_status: &Arc<Mutex<Option<String>>>,
    confirmation: &mut impl Write,
) -> Result<(), Box<dyn Error>> {
    mount_result?;
    if !shutdown_completed {
        return Err("filesystem shutdown did not complete".into());
    }
    let shutdown_status = shutdown_status
        .lock()
        .map_err(|_| "filesystem shutdown status lock was poisoned")?;
    if let Some(error) = shutdown_status.as_ref() {
        return Err(format!("failed to commit dirty files during shutdown: {error}").into());
    }
    writeln!(
        confirmation,
        "QuantumVault unmounted and vault session locked."
    )?;
    confirmation.flush()?;
    Ok(())
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = env::args().skip(1);
    let first = args
        .next()
        .ok_or("Usage: quantumvault-mount [--init] <vault_directory> [mountpoint]")?;
    let initializing = first == "--init";
    let vault_dir = if initializing {
        args.next()
            .ok_or("Usage: quantumvault-mount --init <vault_directory>")?
    } else {
        first
    };
    if initializing {
        if args.next().is_some() {
            return Err("Usage: quantumvault-mount --init <vault_directory>".into());
        }
        let mut pass = password("New vault password: ")?;
        let mut confirm = password("Confirm password: ")?;
        if pass != confirm {
            pass.zeroize();
            confirm.zeroize();
            return Err("Passwords do not match".into());
        }
        let result = VaultSession::init(Path::new(&vault_dir), &pass);
        pass.zeroize();
        confirm.zeroize();
        result?;
        println!("Vault initialized.");
        return Ok(());
    }
    let mountpoint = args
        .next()
        .ok_or("Usage: quantumvault-mount <vault_directory> <mountpoint>")?;
    if args.next().is_some() {
        return Err("Usage: quantumvault-mount <vault_directory> <mountpoint>".into());
    }
    let mut pass = password("Vault password: ")?;
    let session = VaultSession::unlock(Path::new(&vault_dir), &pass);
    pass.zeroize();
    let session = session?;
    let store = EncryptedBackingStore::new(Path::new(&vault_dir))?;
    let filesystem = EncryptedQuantumVaultFs::new(session, store)?;
    let shutdown_status = filesystem.shutdown_status_handle();
    let options = [
        fuser::MountOption::RW,
        fuser::MountOption::DefaultPermissions,
        fuser::MountOption::FSName("quantumvault".to_owned()),
    ];
    println!("Mounting encrypted QuantumVault filesystem at {mountpoint}");
    let shutdown_completed = filesystem.shutdown_completed_handle();
    let mount_result = fuser::mount2(filesystem, mountpoint, &options);
    let stdout = io::stdout();
    finish_mount(
        mount_result,
        shutdown_completed.load(Ordering::Acquire),
        &shutdown_status,
        &mut stdout.lock(),
    )?;
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("quantumvault-mount: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mount_failure_cannot_pass_clean_shutdown_reporting_gate() {
        let shutdown_status = Arc::new(Mutex::new(None));
        let mut confirmation = Vec::new();
        let result = finish_mount(
            Err(io::Error::from_raw_os_error(libc::EPERM)),
            false,
            &shutdown_status,
            &mut confirmation,
        );
        assert!(result.is_err());
        assert!(confirmation.is_empty());
    }

    #[test]
    fn shutdown_timeout_cannot_pass_clean_shutdown_reporting_gate() {
        let shutdown_status = Arc::new(Mutex::new(None));
        let mut confirmation = Vec::new();
        let result = finish_mount(Ok(()), false, &shutdown_status, &mut confirmation);
        assert!(result.is_err());
        assert!(confirmation.is_empty());
    }

    #[test]
    fn unexpected_session_exit_cannot_report_clean_shutdown() {
        let shutdown_status = Arc::new(Mutex::new(None));
        let mut confirmation = Vec::new();
        let result = finish_mount(
            Err(io::Error::from(io::ErrorKind::UnexpectedEof)),
            false,
            &shutdown_status,
            &mut confirmation,
        );
        assert!(result.is_err());
        assert!(confirmation.is_empty());
    }

    #[test]
    fn shutdown_commit_failure_cannot_report_clean_shutdown() {
        let shutdown_status = Arc::new(Mutex::new(Some("commit failed".to_owned())));
        let mut confirmation = Vec::new();
        let result = finish_mount(Ok(()), true, &shutdown_status, &mut confirmation);
        assert!(result.is_err());
        assert!(confirmation.is_empty());
    }

    #[test]
    fn successful_mount_writes_and_flushes_clean_shutdown_confirmation() {
        #[derive(Default)]
        struct Capture {
            bytes: Vec<u8>,
            flushed: bool,
        }
        impl Write for Capture {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                self.bytes.extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                self.flushed = true;
                Ok(())
            }
        }

        let shutdown_status = Arc::new(Mutex::new(None));
        let mut confirmation = Capture::default();
        finish_mount(Ok(()), true, &shutdown_status, &mut confirmation).unwrap();
        assert_eq!(
            confirmation.bytes,
            b"QuantumVault unmounted and vault session locked.\n"
        );
        assert!(confirmation.flushed);
    }

    #[test]
    fn confirmation_write_failure_is_returned_as_shutdown_failure() {
        struct BrokenPipeWriter;
        impl Write for BrokenPipeWriter {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                Err(io::Error::from(io::ErrorKind::BrokenPipe))
            }
            fn flush(&mut self) -> io::Result<()> {
                Err(io::Error::from(io::ErrorKind::BrokenPipe))
            }
        }

        let shutdown_status = Arc::new(Mutex::new(None));
        let result = finish_mount(Ok(()), true, &shutdown_status, &mut BrokenPipeWriter);
        assert!(result.is_err());
    }
}
