use std::env;
use std::fs::{self, File};
use std::io::{self, BufReader, Read};
use std::path::{Path, PathBuf};
use std::process;
use std::time::{SystemTime, UNIX_EPOCH};

use quantumvault::dek::DataEncryptionKey;
use quantumvault::file_crypto::{
    DEFAULT_CHUNK_SIZE, FileCryptoError, QVLT_CHUNK_HEADER_SIZE, QVLT_HEADER_SIZE, decrypt_file,
    encrypt_file,
};
use quantumvault::key_manager::fill_random;
use quantumvault::nonce::{NonceAllocator, NonceDomain};

fn generate_non_zero_id() -> Result<[u8; 16], String> {
    let mut id = [0_u8; 16];
    loop {
        fill_random(&mut id).map_err(|e| format!("CSPRNG failure: {e}"))?;
        if id.iter().any(|&b| b != 0) {
            return Ok(id);
        }
    }
}

fn format_hex_prefix(bytes: &[u8; 16]) -> String {
    bytes
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join("")
}

fn files_match_byte_for_byte(path_a: &Path, path_b: &Path) -> io::Result<bool> {
    let meta_a = fs::metadata(path_a)?;
    let meta_b = fs::metadata(path_b)?;
    if meta_a.len() != meta_b.len() {
        return Ok(false);
    }

    let mut reader_a = BufReader::new(File::open(path_a)?);
    let mut reader_b = BufReader::new(File::open(path_b)?);
    let mut buf_a = [0_u8; 64 * 1024];
    let mut buf_b = [0_u8; 64 * 1024];

    loop {
        let n_a = reader_a.read(&mut buf_a)?;
        if n_a == 0 {
            let n_b = reader_b.read(&mut buf_b[..1])?;
            return Ok(n_b == 0);
        }
        reader_b.read_exact(&mut buf_b[..n_a])?;
        if buf_a[..n_a] != buf_b[..n_a] {
            return Ok(false);
        }
    }
}

fn count_temp_files(dir: &Path) -> io::Result<usize> {
    let mut count = 0;
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        if entry
            .file_name()
            .to_str()
            .is_some_and(|n| n.starts_with(".quantumvault-") && n.ends_with(".tmp"))
        {
            count += 1;
        }
    }
    Ok(count)
}

fn create_demo_run_dir() -> Result<PathBuf, String> {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| format!("system clock error: {e}"))?
        .as_millis();
    let dir =
        PathBuf::from("quantumvault-demo-output").join(format!("run-{}-{}", millis, process::id()));
    fs::create_dir_all(&dir).map_err(|e| format!("failed to create demo output dir: {e}"))?;
    Ok(dir)
}

fn run_demo(input_path: &Path) -> Result<bool, String> {
    // Step 1: Prepare input
    let input_meta = fs::metadata(input_path).map_err(|e| {
        format!(
            "failed to access input file '{}': {e}",
            input_path.display()
        )
    })?;
    if !input_meta.is_file() {
        return Err(format!(
            "input path '{}' is not a regular file",
            input_path.display()
        ));
    }
    let original_size = input_meta.len();

    let demo_dir = create_demo_run_dir()?;
    println!(
        "[Step 1] Input validated: {} ({} bytes)",
        input_path.display(),
        original_size
    );
    println!("         Demo output directory: {}", demo_dir.display());

    // Step 2: Generate cryptographic material
    let dek = DataEncryptionKey::generate().map_err(|e| format!("DEK generation failed: {e}"))?;
    let vault_id = generate_non_zero_id()?;
    let file_id = generate_non_zero_id()?;
    let dek_key_id = dek.key_id();

    let nonce_filename = "file_chunks.qvnc";
    let nonce_allocator = NonceAllocator::init_new(
        &demo_dir,
        nonce_filename,
        vault_id,
        dek_key_id,
        NonceDomain::FileChunk,
    )
    .map_err(|e| format!("nonce allocator initialization failed: {e}"))?;

    println!("[Step 2] Generated fresh 256-bit DEK ({dek:?})");
    println!(
        "         Vault ID (non-secret): {}",
        format_hex_prefix(&vault_id)
    );
    println!(
        "         File ID  (non-secret): {}",
        format_hex_prefix(&file_id)
    );
    println!(
        "         DEK Key ID (SHA-256):  {}",
        format_hex_prefix(&dek_key_id)
    );
    println!(
        "         Persistent nonce state: {}",
        demo_dir.join(nonce_filename).display()
    );

    // Step 3: Encrypt (actual AES-256-GCM chunked encryption, standalone engine)
    let encrypted_filename = "encrypted.qvlt";
    let encrypted_path = demo_dir.join(encrypted_filename);
    let enc_header = encrypt_file(
        input_path,
        &demo_dir,
        encrypted_filename,
        &dek,
        &nonce_allocator,
        vault_id,
        file_id,
        DEFAULT_CHUNK_SIZE,
    )
    .map_err(|e| format!("AES-256-GCM encryption failed: {e}"))?;

    let encrypted_size = fs::metadata(&encrypted_path)
        .map_err(|e| format!("failed to stat encrypted file: {e}"))?
        .len();

    println!(
        "[Step 3] Actual AES-256-GCM chunked encryption complete (standalone engine, non-FUSE)"
    );
    println!("         Encrypted file: {}", encrypted_path.display());
    println!("         Encrypted size: {} bytes", encrypted_size);
    println!("         Chunk count:    {}", enc_header.chunk_count);

    // Step 4: Decrypt
    let recovered_filename = "recovered.txt";
    let recovered_path = demo_dir.join(recovered_filename);
    let dec_header = decrypt_file(
        &encrypted_path,
        &demo_dir,
        recovered_filename,
        &dek,
        &vault_id,
        &file_id,
    )
    .map_err(|e| format!("AES-256-GCM decryption failed: {e}"))?;

    println!("[Step 4] AES-256-GCM decryption & authentication succeeded");
    println!("         Recovered file: {}", recovered_path.display());
    println!("         Authenticated chunks: {}", dec_header.chunk_count);

    // Step 5: Verify round trip
    let recovered_size = fs::metadata(&recovered_path)
        .map_err(|e| format!("failed to stat recovered file: {e}"))?
        .len();
    let round_trip_ok = files_match_byte_for_byte(input_path, &recovered_path)
        .map_err(|e| format!("round-trip comparison error: {e}"))?;

    println!("[Step 5] Round-trip verification:");
    println!("         Original file size:  {} bytes", original_size);
    println!("         Recovered file size: {} bytes", recovered_size);
    println!(
        "         Byte-for-byte match: {}",
        if round_trip_ok { "YES" } else { "NO" }
    );
    println!("         Encrypted chunks:    {}", enc_header.chunk_count);

    // Step 6: Tampering demonstration
    let encrypted_bytes_before = fs::read(&encrypted_path)
        .map_err(|e| format!("failed to read .qvlt for tampering test: {e}"))?;
    let tamper_offset = QVLT_HEADER_SIZE + QVLT_CHUNK_HEADER_SIZE;
    if encrypted_bytes_before.len() <= tamper_offset {
        return Err("encrypted .qvlt file unexpectedly lacks chunk ciphertext bytes".to_string());
    }

    let tampered_path = demo_dir.join("tampered.qvlt");
    let mut tampered_bytes = encrypted_bytes_before.clone();
    tampered_bytes[tamper_offset] ^= 0x01;
    fs::write(&tampered_path, &tampered_bytes)
        .map_err(|e| format!("failed to write tampered .qvlt copy: {e}"))?;

    let tampered_recovered_filename = "tampered_recovered.txt";
    let tampered_recovered_path = demo_dir.join(tampered_recovered_filename);
    let tamper_res = decrypt_file(
        &tampered_path,
        &demo_dir,
        tampered_recovered_filename,
        &dek,
        &vault_id,
        &file_id,
    );

    let temp_leftovers =
        count_temp_files(&demo_dir).map_err(|e| format!("failed to inspect demo dir: {e}"))?;
    let encrypted_preserved = fs::read(&encrypted_path)
        .map(|b| b == encrypted_bytes_before)
        .unwrap_or(false);

    let tampering_detected = matches!(tamper_res, Err(FileCryptoError::Authentication))
        && !tampered_recovered_path.exists()
        && temp_leftovers == 0
        && encrypted_preserved;

    println!(
        "[Step 6] Tampering demonstration (flipped 1 byte at ciphertext offset {}):",
        tamper_offset
    );
    if tampering_detected {
        println!("         TAMPERING DETECTED — AES-256-GCM authentication failed.");
        println!("         No plaintext output published; temporary files cleaned up.");
    } else {
        println!("         UNEXPECTED RESULT: {:?}", tamper_res);
    }

    // Step 7: Summary
    println!();
    println!("QUANTUMVAULT ENCRYPTION DEMO");
    println!("----------------------------");
    println!("Input file: {}", input_path.display());
    println!("Encrypted file: {}", encrypted_path.display());
    println!("Recovered file: {}", recovered_path.display());
    println!("Encryption algorithm: AES-256-GCM");
    println!("Chunk size: {} bytes", DEFAULT_CHUNK_SIZE);
    println!("Chunk count: {}", enc_header.chunk_count);
    println!("Nonce allocation: Persistent");
    println!(
        "Round-trip verification: {}",
        if round_trip_ok { "PASS" } else { "FAIL" }
    );
    println!(
        "Tampering detection: {}",
        if tampering_detected { "PASS" } else { "FAIL" }
    );
    println!();
    println!("DEMO COMPLETE");

    Ok(round_trip_ok && tampering_detected)
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() != 2 || args[1] == "-h" || args[1] == "--help" {
        eprintln!("Usage: quantumvault-demo <input-file-path>");
        process::exit(if args.len() == 2 { 0 } else { 2 });
    }

    let input_path = PathBuf::from(&args[1]);
    match run_demo(&input_path) {
        Ok(true) => {}
        Ok(false) => process::exit(1),
        Err(err) => {
            eprintln!("Error: {err}");
            process::exit(1);
        }
    }
}
