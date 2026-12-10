use std::{env, path::Path, process::ExitCode};

use quantumvault::{
    filesystem::{backing_store::EncryptedBackingStore, encrypted::EncryptedQuantumVaultFs},
    vault::VaultSession,
};
use zeroize::Zeroize;

fn password(prompt: &str) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let value = rpassword::prompt_password(prompt)?;
    Ok(value.into_bytes())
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
    let options = [
        fuser::MountOption::RW,
        fuser::MountOption::DefaultPermissions,
        fuser::MountOption::FSName("quantumvault".to_owned()),
    ];
    println!("Mounting encrypted QuantumVault filesystem at {mountpoint}");
    fuser::mount2(filesystem, mountpoint, &options)?;
    println!("QuantumVault unmounted and vault session locked.");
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
