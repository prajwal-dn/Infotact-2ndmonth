use std::env;
use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use quantumvault::key_manager::{MLDSA_PRIVATE_KEY_FILENAME, MLKEM_PRIVATE_KEY_FILENAME};
use quantumvault::vault::{
    MLDSA_PUBLIC_KEY_FILENAME, MLKEM_STATE_FILENAME, VAULT_FILENAME, VaultRecord, VaultSession,
};
use zeroize::Zeroize;

fn password(prompt: &str) -> Result<Vec<u8>, Box<dyn Error>> {
    Ok(rpassword::prompt_password(prompt)?.into_bytes())
}

fn init(path: &Path) -> Result<(), Box<dyn Error>> {
    fs::create_dir_all(path)?;
    let mut pass = password("New vault password: ")?;
    let mut confirm = password("Confirm password: ")?;
    if pass != confirm {
        pass.zeroize();
        confirm.zeroize();
        return Err("passwords do not match".into());
    }
    let result = VaultSession::init(path, &pass);
    pass.zeroize();
    confirm.zeroize();
    result?;
    println!("Vault initialized with ML-KEM-768 key establishment and ML-DSA-65 signing keys.");
    Ok(())
}

fn keygen(path: &Path) -> Result<(), Box<dyn Error>> {
    let mut pass = password("Vault password: ")?;
    let result = (|| {
        let mut session = VaultSession::unlock(path, &pass)?;
        if session.pqc_enabled() {
            println!("Post-quantum vault keys are already enabled.");
            return Ok(());
        }
        session.enable_pqc(&pass)?;
        println!("ML-KEM-768 and ML-DSA-65 keys generated and protected.");
        Ok(())
    })();
    pass.zeroize();
    result
}

fn mount(vault: &str, mountpoint: &str) -> Result<(), Box<dyn Error>> {
    let mut mount_binary = env::current_exe()?;
    let filename = if cfg!(windows) {
        "quantumvault-mount.exe"
    } else {
        "quantumvault-mount"
    };
    mount_binary.set_file_name(filename);
    let command = if mount_binary.is_file() {
        mount_binary.as_os_str().to_owned()
    } else {
        std::ffi::OsString::from("quantumvault-mount")
    };
    let status = Command::new(command).arg(vault).arg(mountpoint).status()?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("mount command exited with {status}").into())
    }
}

fn unmount(mountpoint: &str) -> Result<(), Box<dyn Error>> {
    let mut last_error = None;
    for utility in ["fusermount3", "fusermount"] {
        match Command::new(utility).args(["-u", mountpoint]).status() {
            Ok(status) if status.success() => {
                println!("Unmount request completed for {mountpoint}.");
                return Ok(());
            }
            Ok(status) => last_error = Some(format!("{utility} exited with {status}")),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => last_error = Some(format!("could not run {utility}: {error}")),
        }
    }
    Err(last_error
        .unwrap_or_else(|| "neither fusermount3 nor fusermount is installed".to_owned())
        .into())
}

fn status(vault: &Path, mountpoint: Option<&str>) -> Result<(), Box<dyn Error>> {
    let record = VaultRecord::from_bytes(&fs::read(vault.join(VAULT_FILENAME))?)?;
    let pqc_files = [
        MLKEM_STATE_FILENAME,
        MLKEM_PRIVATE_KEY_FILENAME,
        MLDSA_PUBLIC_KEY_FILENAME,
        MLDSA_PRIVATE_KEY_FILENAME,
    ];
    let present = pqc_files
        .iter()
        .filter(|name| vault.join(name).is_file())
        .count();
    let pqc_state = if present == pqc_files.len() {
        "key records present (locked state not verified)"
    } else if present == 0 {
        "legacy, no PQC key records"
    } else {
        "incomplete PQC key records"
    };
    let mounted = if let Some(path) = mountpoint {
        Command::new("mountpoint")
            .args(["-q", path])
            .status()
            .is_ok_and(|status| status.success())
    } else {
        fs::read_to_string("/proc/self/mountinfo").is_ok_and(|content| {
            content
                .lines()
                .any(|line| line.contains("fuse.quantumvault"))
        })
    };
    println!(
        "Vault ID: {}",
        record
            .vault_id
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    );
    println!("Post-quantum key files: {pqc_state}");
    println!("QuantumVault FUSE mount visible: {mounted}");
    Ok(())
}

fn run() -> Result<ExitCode, Box<dyn Error>> {
    let mut args = env::args().skip(1);
    let command = args.next().unwrap_or_default();
    match command.as_str() {
        "init" => {
            let path = args
                .next()
                .ok_or("usage: quantumvault init <vault-directory>")?;
            if args.next().is_some() {
                return Err("usage: quantumvault init <vault-directory>".into());
            }
            init(Path::new(&path))?;
        }
        "keygen" => {
            let path = args
                .next()
                .ok_or("usage: quantumvault keygen <vault-directory>")?;
            if args.next().is_some() {
                return Err("usage: quantumvault keygen <vault-directory>".into());
            }
            keygen(Path::new(&path))?;
        }
        "mount" => {
            let vault = args
                .next()
                .ok_or("usage: quantumvault mount <vault-directory> <mountpoint>")?;
            let mountpoint = args
                .next()
                .ok_or("usage: quantumvault mount <vault-directory> <mountpoint>")?;
            if args.next().is_some() {
                return Err("usage: quantumvault mount <vault-directory> <mountpoint>".into());
            }
            mount(&vault, &mountpoint)?;
        }
        "unmount" => {
            let mountpoint = args
                .next()
                .ok_or("usage: quantumvault unmount <mountpoint>")?;
            if args.next().is_some() {
                return Err("usage: quantumvault unmount <mountpoint>".into());
            }
            unmount(&mountpoint)?;
        }
        "status" => {
            let vault = PathBuf::from(
                args.next()
                    .ok_or("usage: quantumvault status <vault-directory> [mountpoint]")?,
            );
            let mountpoint = args.next();
            if args.next().is_some() {
                return Err("usage: quantumvault status <vault-directory> [mountpoint]".into());
            }
            status(&vault, mountpoint.as_deref())?;
        }
        _ => {
            return Err("usage: quantumvault <init|keygen|mount|unmount|status> ...".into());
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(error) => {
            eprintln!("quantumvault: {error}");
            ExitCode::FAILURE
        }
    }
}
