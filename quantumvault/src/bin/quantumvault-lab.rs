use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{self, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

use quantumvault::dek::DataEncryptionKey;
use quantumvault::file_crypto::{DEFAULT_CHUNK_SIZE, decrypt_file, encrypt_file};
use quantumvault::key_manager::fill_random;
use quantumvault::nonce::{NonceAllocator, NonceDomain};

const LISTEN_ADDR: &str = "127.0.0.1:3001";
const LISTEN_ADDR_ENV: &str = "QUANTUMVAULT_LAB_BIND";
const MAX_UPLOAD_BYTES: usize = 16 * 1024 * 1024;
const MAX_HEADER_BYTES: usize = 16 * 1024;

struct LabSession {
    dek: DataEncryptionKey,
    vault_id: [u8; 16],
    file_id: [u8; 16],
    original_filename: String,
    original_size: u64,
    session_dir: PathBuf,
    decrypted_ready: bool,
}

impl Drop for LabSession {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.session_dir);
    }
}

type SessionStore = Arc<Mutex<HashMap<String, LabSession>>>;

fn generate_non_zero_id() -> Result<[u8; 16], String> {
    let mut id = [0_u8; 16];
    loop {
        fill_random(&mut id).map_err(|e| format!("CSPRNG failure: {e}"))?;
        if id.iter().any(|&b| b != 0) {
            return Ok(id);
        }
    }
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn sanitize_filename(raw: &str) -> String {
    let base = Path::new(raw)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("sample.txt");
    let cleaned: String = base
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        .collect();
    if cleaned.is_empty() {
        "sample.txt".to_string()
    } else {
        cleaned
    }
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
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

fn quantumvault_mount_present() -> bool {
    let Ok(mountinfo) = fs::read_to_string("/proc/self/mountinfo") else {
        return false;
    };
    mountinfo.lines().any(|line| {
        let Some((_, filesystem)) = line.split_once(" - ") else {
            return false;
        };
        let mut fields = filesystem.split_whitespace();
        let filesystem_type = fields.next().unwrap_or_default();
        let source = fields.next().unwrap_or_default();
        filesystem_type.starts_with("fuse")
            && (filesystem_type.contains("quantumvault") || source == "quantumvault")
    })
}

fn write_response(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
) -> io::Result<()> {
    let mut header = format!(
        "HTTP/1.1 {status}\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {}\r\n\
         Cache-Control: no-store\r\n\
         X-Content-Type-Options: nosniff\r\n\
         Connection: close\r\n",
        body.len()
    );
    for (k, v) in extra_headers {
        header.push_str(&format!("{k}: {v}\r\n"));
    }
    header.push_str("\r\n");
    stream.write_all(header.as_bytes())?;
    stream.write_all(body)?;
    stream.flush()
}

fn write_json_error(stream: &mut TcpStream, status: &str, msg: &str) -> io::Result<()> {
    let body = format!(r#"{{"error":"{}"}}"#, json_escape(msg));
    write_response(stream, status, "application/json", &[], body.as_bytes())
}

struct ParsedRequest {
    method: String,
    path: String,
    query: HashMap<String, String>,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

fn read_http_request(stream: &mut TcpStream) -> Result<ParsedRequest, String> {
    let mut raw = Vec::with_capacity(4096);
    let mut chunk = [0_u8; 4096];
    let header_end;

    loop {
        let n = stream
            .read(&mut chunk)
            .map_err(|e| format!("read error: {e}"))?;
        if n == 0 {
            return Err("unexpected EOF while reading headers".to_string());
        }
        raw.extend_from_slice(&chunk[..n]);
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
        if raw.len() > MAX_HEADER_BYTES {
            return Err("HTTP headers exceed maximum size".to_string());
        }
    }

    let header_str =
        std::str::from_utf8(&raw[..header_end]).map_err(|_| "invalid UTF-8 headers".to_string())?;
    let mut lines = header_str.split("\r\n");
    let req_line = lines.next().ok_or("missing request line")?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next().ok_or("missing method")?.to_string();
    let target = parts.next().ok_or("missing target")?;

    let (path, query_str) = match target.split_once('?') {
        Some((p, q)) => (p.to_string(), q),
        None => (target.to_string(), ""),
    };

    let mut query = HashMap::new();
    for pair in query_str.split('&').filter(|s| !s.is_empty()) {
        if let Some((k, v)) = pair.split_once('=') {
            query.insert(k.to_string(), v.to_string());
        }
    }

    let mut headers = HashMap::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let content_length: usize = headers
        .get("content-length")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0);
    if content_length > MAX_UPLOAD_BYTES {
        return Err(format!(
            "payload exceeds maximum allowed size ({MAX_UPLOAD_BYTES} bytes)"
        ));
    }

    let mut body = raw[header_end..].to_vec();
    while body.len() < content_length {
        let remaining = content_length - body.len();
        let to_read = remaining.min(chunk.len());
        let n = stream
            .read(&mut chunk[..to_read])
            .map_err(|e| format!("body read error: {e}"))?;
        if n == 0 {
            return Err("unexpected EOF while reading body".to_string());
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(content_length);

    Ok(ParsedRequest {
        method,
        path,
        query,
        headers,
        body,
    })
}

fn handle_encrypt(req: &ParsedRequest, store: &SessionStore) -> Result<String, (String, String)> {
    if req.body.len() > MAX_UPLOAD_BYTES {
        return Err((
            "413 Payload Too Large".into(),
            format!("payload exceeds maximum allowed size ({MAX_UPLOAD_BYTES} bytes)"),
        ));
    }
    let filename = req
        .headers
        .get("x-filename")
        .map(|s| sanitize_filename(s))
        .unwrap_or_else(|| "sample.txt".to_string());

    let session_bytes =
        generate_non_zero_id().map_err(|e| ("500 Internal Server Error".into(), e))?;
    let session_id = to_hex(&session_bytes);

    let vault_id = generate_non_zero_id().map_err(|e| ("500 Internal Server Error".into(), e))?;
    let file_id = generate_non_zero_id().map_err(|e| ("500 Internal Server Error".into(), e))?;
    let dek = DataEncryptionKey::generate().map_err(|e| {
        (
            "500 Internal Server Error".into(),
            format!("DEK generation failed: {e}"),
        )
    })?;
    let dek_key_id = dek.key_id();

    let session_dir = std::env::temp_dir()
        .join("quantumvault-lab-sessions")
        .join(&session_id);
    fs::create_dir_all(&session_dir).map_err(|e| {
        (
            "500 Internal Server Error".into(),
            format!("temp dir error: {e}"),
        )
    })?;

    #[cfg(unix)]
    if let Err(e) = fs::set_permissions(&session_dir, fs::Permissions::from_mode(0o700)) {
        let _ = fs::remove_dir_all(&session_dir);
        return Err((
            "500 Internal Server Error".into(),
            format!("restrict temporary session permissions failed: {e}"),
        ));
    }

    let input_path = session_dir.join("input_original.txt");
    if let Err(e) = fs::write(&input_path, &req.body) {
        let _ = fs::remove_dir_all(&session_dir);
        return Err((
            "500 Internal Server Error".into(),
            format!("write input error: {e}"),
        ));
    }

    let nonce_alloc = match NonceAllocator::init_new(
        &session_dir,
        "file_chunks.qvnc",
        vault_id,
        dek_key_id,
        NonceDomain::FileChunk,
    ) {
        Ok(a) => a,
        Err(e) => {
            let _ = fs::remove_dir_all(&session_dir);
            return Err((
                "500 Internal Server Error".into(),
                format!("nonce allocator init failed: {e}"),
            ));
        }
    };

    let enc_header = match encrypt_file(
        &input_path,
        &session_dir,
        "encrypted.qvlt",
        &dek,
        &nonce_alloc,
        vault_id,
        file_id,
        DEFAULT_CHUNK_SIZE,
    ) {
        Ok(h) => h,
        Err(e) => {
            let _ = fs::remove_dir_all(&session_dir);
            return Err((
                "500 Internal Server Error".into(),
                format!("AES-256-GCM encryption failed: {e}"),
            ));
        }
    };

    let encrypted_size = fs::metadata(session_dir.join("encrypted.qvlt"))
        .map(|m| m.len())
        .unwrap_or(0);
    let original_size = req.body.len() as u64;
    let next_counter = nonce_alloc.next_counter().unwrap_or(enc_header.chunk_count);

    let json = format!(
        r#"{{"session_id":"{}","filename":"{}","original_size":{},"encrypted_size":{},"algorithm":"AES-256-GCM","chunk_size":{},"chunk_count":{},"dek_key_id":"{}","vault_id":"{}","file_id":"{}","nonce_allocation":"Persistent (.qvnc, NonceDomain::FileChunk, counter={})"}}"#,
        session_id,
        json_escape(&filename),
        original_size,
        encrypted_size,
        DEFAULT_CHUNK_SIZE,
        enc_header.chunk_count,
        to_hex(&dek_key_id),
        to_hex(&vault_id),
        to_hex(&file_id),
        next_counter
    );

    let mut guard = store.lock().map_err(|_| {
        (
            "500 Internal Server Error".into(),
            "session lock poisoned".into(),
        )
    })?;
    // Keep session store bounded in memory for a local presentation server
    if guard.len() >= 16 {
        guard.clear();
    }
    guard.insert(
        session_id,
        LabSession {
            dek,
            vault_id,
            file_id,
            original_filename: filename,
            original_size,
            session_dir,
            decrypted_ready: false,
        },
    );

    Ok(json)
}

fn cleanup_session(req: &ParsedRequest, store: &SessionStore) -> Result<String, (String, String)> {
    let session_id = req
        .query
        .get("session")
        .ok_or_else(|| ("400 Bad Request".into(), "missing session parameter".into()))?;
    let mut guard = store.lock().map_err(|_| {
        (
            "500 Internal Server Error".into(),
            "session lock poisoned".into(),
        )
    })?;
    guard.remove(session_id);
    Ok(r#"{"cleaned":true}"#.to_owned())
}

fn health_json() -> String {
    format!(
        "{{\"ok\":true,\"engine\":\"quantumvault-rust\",\"fuse_writes\":\"disabled\",\"lab_pqc\":false,\"pqc\":{{\"mlkem768\":{},\"mldsa65\":{}}},\"mounted_vault\":{}}}",
        quantumvault::crypto::mlkem768_available(),
        quantumvault::crypto::mldsa65_available(),
        quantumvault_mount_present(),
    )
}

fn handle_decrypt(req: &ParsedRequest, store: &SessionStore) -> Result<String, (String, String)> {
    let session_id = req
        .query
        .get("session")
        .ok_or_else(|| ("400 Bad Request".into(), "missing session parameter".into()))?;

    let mut guard = store.lock().map_err(|_| {
        (
            "500 Internal Server Error".into(),
            "session lock poisoned".into(),
        )
    })?;
    let session = guard.get_mut(session_id).ok_or_else(|| {
        (
            "404 Not Found".into(),
            "session not found or expired".into(),
        )
    })?;

    let enc_path = session.session_dir.join("encrypted.qvlt");
    let dec_header = decrypt_file(
        &enc_path,
        &session.session_dir,
        "recovered.txt",
        &session.dek,
        &session.vault_id,
        &session.file_id,
    )
    .map_err(|e| ("400 Bad Request".into(), format!("decryption failed: {e}")))?;

    let orig_path = session.session_dir.join("input_original.txt");
    let rec_path = session.session_dir.join("recovered.txt");
    let recovered_size = fs::metadata(&rec_path).map(|m| m.len()).unwrap_or(0);
    let round_trip_match = files_match_byte_for_byte(&orig_path, &rec_path).unwrap_or(false);
    session.decrypted_ready = round_trip_match;

    Ok(format!(
        r#"{{"session_id":"{}","filename":"{}","original_size":{},"recovered_size":{},"authenticated_chunks":{},"round_trip_match":{},"decryption_status":"{}"}}"#,
        json_escape(session_id),
        json_escape(&session.original_filename),
        session.original_size,
        recovered_size,
        dec_header.chunk_count,
        round_trip_match,
        if round_trip_match {
            "AUTHENTICATED"
        } else {
            "MISMATCH"
        }
    ))
}

fn handle_client(mut stream: TcpStream, store: &SessionStore) {
    let req = match read_http_request(&mut stream) {
        Ok(r) => r,
        Err(err) => {
            let _ = write_json_error(&mut stream, "400 Bad Request", &err);
            return;
        }
    };

    if req.method == "OPTIONS" {
        let _ = write_response(&mut stream, "204 No Content", "text/plain", &[], b"");
        return;
    }

    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/api/health") => {
            let body = health_json();
            let _ = write_response(
                &mut stream,
                "200 OK",
                "application/json",
                &[],
                body.as_bytes(),
            );
        }
        ("POST", "/api/encrypt") => match handle_encrypt(&req, store) {
            Ok(json) => {
                let _ = write_response(
                    &mut stream,
                    "200 OK",
                    "application/json",
                    &[],
                    json.as_bytes(),
                );
            }
            Err((status, msg)) => {
                let _ = write_json_error(&mut stream, &status, &msg);
            }
        },
        ("POST", "/api/decrypt") => match handle_decrypt(&req, store) {
            Ok(json) => {
                let _ = write_response(
                    &mut stream,
                    "200 OK",
                    "application/json",
                    &[],
                    json.as_bytes(),
                );
            }
            Err((status, msg)) => {
                let _ = write_json_error(&mut stream, &status, &msg);
            }
        },
        ("GET", "/api/download/qvlt") => {
            let Some(session_id) = req.query.get("session") else {
                let _ = write_json_error(&mut stream, "400 Bad Request", "missing session");
                return;
            };
            let guard = match store.lock() {
                Ok(g) => g,
                Err(_) => {
                    let _ =
                        write_json_error(&mut stream, "500 Internal Server Error", "lock error");
                    return;
                }
            };
            let Some(session) = guard.get(session_id) else {
                let _ = write_json_error(&mut stream, "404 Not Found", "session not found");
                return;
            };
            let Ok(bytes) = fs::read(session.session_dir.join("encrypted.qvlt")) else {
                let _ = write_json_error(&mut stream, "404 Not Found", "encrypted file missing");
                return;
            };
            let stem = Path::new(&session.original_filename)
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("encrypted");
            let disp = format!("attachment; filename=\"{stem}.qvlt\"");
            let _ = write_response(
                &mut stream,
                "200 OK",
                "application/octet-stream",
                &[("Content-Disposition", &disp)],
                &bytes,
            );
        }
        ("GET", "/api/download/recovered") => {
            let Some(session_id) = req.query.get("session") else {
                let _ = write_json_error(&mut stream, "400 Bad Request", "missing session");
                return;
            };
            let guard = match store.lock() {
                Ok(g) => g,
                Err(_) => {
                    let _ =
                        write_json_error(&mut stream, "500 Internal Server Error", "lock error");
                    return;
                }
            };
            let Some(session) = guard.get(session_id) else {
                let _ = write_json_error(&mut stream, "404 Not Found", "session not found");
                return;
            };
            if !session.decrypted_ready {
                let _ = write_json_error(&mut stream, "400 Bad Request", "file not decrypted yet");
                return;
            }
            let Ok(bytes) = fs::read(session.session_dir.join("recovered.txt")) else {
                let _ = write_json_error(&mut stream, "404 Not Found", "recovered file missing");
                return;
            };
            let disp = format!(
                "attachment; filename=\"recovered_{}\"",
                session.original_filename
            );
            let _ = write_response(
                &mut stream,
                "200 OK",
                "text/plain; charset=utf-8",
                &[("Content-Disposition", &disp)],
                &bytes,
            );
        }
        ("POST", "/api/cleanup") => match cleanup_session(&req, store) {
            Ok(body) => {
                let _ = write_response(
                    &mut stream,
                    "200 OK",
                    "application/json",
                    &[],
                    body.as_bytes(),
                );
            }
            Err((status, msg)) => {
                let _ = write_json_error(&mut stream, &status, &msg);
            }
        },
        _ => {
            let _ = write_json_error(&mut stream, "404 Not Found", "endpoint not found");
        }
    }
}

fn main() {
    let listen_addr = std::env::var(LISTEN_ADDR_ENV).unwrap_or_else(|_| LISTEN_ADDR.to_owned());
    let listener = TcpListener::bind(&listen_addr).unwrap_or_else(|e| {
        eprintln!("Failed to bind {listen_addr}: {e}");
        std::process::exit(1);
    });
    println!("QuantumVault Live Encryption Lab server listening on http://{listen_addr}");
    println!("Using Rust file_crypto / dek / nonce modules (this lab does not mount FUSE)");

    let store: SessionStore = Arc::new(Mutex::new(HashMap::new()));
    for incoming in listener.incoming() {
        match incoming {
            Ok(stream) => {
                let store_clone = Arc::clone(&store);
                std::thread::spawn(move || handle_client(stream, &store_clone));
            }
            Err(err) => {
                eprintln!("Accept error: {err}");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(method: &str, path: &str, body: Vec<u8>) -> ParsedRequest {
        ParsedRequest {
            method: method.to_owned(),
            path: path.to_owned(),
            query: HashMap::new(),
            headers: HashMap::new(),
            body,
        }
    }

    fn session_id(response: &str) -> String {
        response
            .split_once("\"session_id\":\"")
            .and_then(|(_, rest)| rest.split_once('"'))
            .map(|(id, _)| id.to_owned())
            .expect("encrypt response contains a session ID")
    }

    #[test]
    fn health_reports_pqc_fuse_and_mount_status_fields() {
        let body = health_json();
        assert!(body.contains("\"engine\":\"quantumvault-rust\""));
        assert!(body.contains("\"fuse_writes\":\"disabled\""));
        assert!(body.contains("\"lab_pqc\":false"));
        assert!(body.contains("\"mlkem768\":"));
        assert!(body.contains("\"mldsa65\":"));
        assert!(body.contains("\"mounted_vault\":"));
    }

    #[test]
    fn encrypt_decrypt_and_cleanup_api_operations_round_trip() {
        let store: SessionStore = Arc::new(Mutex::new(HashMap::new()));
        let bytes = b"safe lab API regression sample".to_vec();
        let mut encrypt_request = request("POST", "/api/encrypt", bytes.clone());
        encrypt_request
            .headers
            .insert("x-filename".to_owned(), "sample.txt".to_owned());
        let encrypted = handle_encrypt(&encrypt_request, &store).unwrap();
        assert!(encrypted.contains("\"algorithm\":\"AES-256-GCM\""));
        let id = session_id(&encrypted);

        let mut decrypt_request = request("POST", "/api/decrypt", Vec::new());
        decrypt_request
            .query
            .insert("session".to_owned(), id.clone());
        let decrypted = handle_decrypt(&decrypt_request, &store).unwrap();
        assert!(decrypted.contains("\"round_trip_match\":true"));
        assert!(decrypted.contains("\"decryption_status\":\"AUTHENTICATED\""));

        let mut cleanup_request = request("POST", "/api/cleanup", Vec::new());
        cleanup_request.query.insert("session".to_owned(), id);
        assert_eq!(
            cleanup_session(&cleanup_request, &store).unwrap(),
            r#"{"cleaned":true}"#
        );
        assert!(store.lock().unwrap().is_empty());
    }

    #[test]
    fn encrypt_api_rejects_oversized_body() {
        let store: SessionStore = Arc::new(Mutex::new(HashMap::new()));
        let req = request("POST", "/api/encrypt", vec![0; MAX_UPLOAD_BYTES + 1]);
        let error = handle_encrypt(&req, &store).unwrap_err();
        assert_eq!(error.0, "413 Payload Too Large");
        assert!(store.lock().unwrap().is_empty());
    }
}
