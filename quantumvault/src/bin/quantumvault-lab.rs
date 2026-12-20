use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{self, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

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
const MAX_SESSIONS: usize = 32;
const SESSION_TTL: Duration = Duration::from_secs(30 * 60);
const CORS_ORIGINS_ENV: &str = "QUANTUMVAULT_LAB_CORS_ORIGINS";
const SOCKET_IO_TIMEOUT: Duration = Duration::from_secs(15);

struct LabSession {
    dek: DataEncryptionKey,
    vault_id: [u8; 16],
    file_id: [u8; 16],
    original_filename: String,
    original_size: u64,
    session_dir: PathBuf,
    decrypted_ready: bool,
    last_activity: Instant,
}

impl Drop for LabSession {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.session_dir);
    }
}

struct SessionState {
    sessions: HashMap<String, LabSession>,
    reserved: usize,
}

impl SessionState {
    fn new() -> Self {
        Self {
            sessions: HashMap::new(),
            reserved: 0,
        }
    }
}

type SessionStore = Arc<Mutex<SessionState>>;

fn purge_expired_sessions(
    state: &mut SessionState,
    now: Instant,
    ttl: Duration,
) -> Vec<LabSession> {
    let expired_keys: Vec<String> = state
        .sessions
        .iter()
        .filter(|(_, session)| now.duration_since(session.last_activity) >= ttl)
        .map(|(k, _)| k.clone())
        .collect();
    let mut expired = Vec::with_capacity(expired_keys.len());
    for key in expired_keys {
        if let Some(session) = state.sessions.remove(&key) {
            expired.push(session);
        }
    }
    expired
}

struct SlotReservation {
    store: SessionStore,
    committed: bool,
}

impl SlotReservation {
    fn reserve(
        store: &SessionStore,
        max_sessions: usize,
        now: Instant,
        ttl: Duration,
    ) -> Result<Self, (String, String)> {
        let (expired, res) = {
            let mut guard = store.lock().map_err(|_| {
                (
                    "500 Internal Server Error".into(),
                    "session lock poisoned".into(),
                )
            })?;
            let expired = purge_expired_sessions(&mut guard, now, ttl);
            if guard.sessions.len() + guard.reserved >= max_sessions {
                (
                    expired,
                    Err((
                        "429 Too Many Requests".into(),
                        "session limit reached; try again later".into(),
                    )),
                )
            } else {
                guard.reserved += 1;
                (
                    expired,
                    Ok(Self {
                        store: Arc::clone(store),
                        committed: false,
                    }),
                )
            }
        };
        drop(expired);
        res
    }

    fn commit(mut self, session_id: String, session: LabSession) -> Result<(), (String, String)> {
        let mut guard = self.store.lock().map_err(|_| {
            (
                "500 Internal Server Error".into(),
                "session lock poisoned".into(),
            )
        })?;
        guard.reserved = guard.reserved.saturating_sub(1);
        guard.sessions.insert(session_id, session);
        self.committed = true;
        Ok(())
    }
}

impl Drop for SlotReservation {
    fn drop(&mut self) {
        if !self.committed
            && let Ok(mut guard) = self.store.lock()
        {
            guard.reserved = guard.reserved.saturating_sub(1);
        }
    }
}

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

fn write_json_error(
    stream: &mut TcpStream,
    status: &str,
    extra_headers: &[(&str, &str)],
    msg: &str,
) -> io::Result<()> {
    let body = format!(r#"{{"error":"{}"}}"#, json_escape(msg));
    write_response(
        stream,
        status,
        "application/json",
        extra_headers,
        body.as_bytes(),
    )
}

fn parse_cors_allowlist(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(|entry| entry.trim().trim_end_matches('/'))
        .filter(|origin| {
            if origin.is_empty() || *origin == "*" {
                return false;
            }
            let Some(rest) = origin
                .strip_prefix("https://")
                .or_else(|| origin.strip_prefix("http://"))
            else {
                return false;
            };
            !rest.is_empty()
                && !rest.contains('/')
                && !rest.contains('?')
                && !rest.contains('#')
                && !rest.chars().any(char::is_whitespace)
        })
        .map(ToOwned::to_owned)
        .collect()
}

fn cors_headers_for_origin<'a>(
    origin: Option<&'a str>,
    allowlist: &[String],
) -> Vec<(&'static str, &'a str)> {
    let Some(origin) = origin else {
        return Vec::new();
    };
    if allowlist.iter().any(|allowed| allowed == origin) {
        vec![
            ("Access-Control-Allow-Origin", origin),
            ("Vary", "Origin"),
            ("Access-Control-Allow-Methods", "GET, POST, OPTIONS"),
            ("Access-Control-Allow-Headers", "Content-Type, X-Filename"),
        ]
    } else {
        Vec::new()
    }
}

struct ParsedRequest {
    method: String,
    path: String,
    query: HashMap<String, String>,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

fn read_http_request(stream: &mut TcpStream) -> Result<ParsedRequest, (String, String)> {
    let bad = |msg: &str| ("400 Bad Request".to_string(), msg.to_string());
    let mut raw = Vec::with_capacity(4096);
    let mut chunk = [0_u8; 4096];
    let header_end;

    loop {
        let n = stream
            .read(&mut chunk)
            .map_err(|e| bad(&format!("read error: {e}")))?;
        if n == 0 {
            return Err(bad("unexpected EOF while reading headers"));
        }
        raw.extend_from_slice(&chunk[..n]);
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
        if raw.len() > MAX_HEADER_BYTES {
            return Err(bad("HTTP headers exceed maximum size"));
        }
    }

    let header_str =
        std::str::from_utf8(&raw[..header_end]).map_err(|_| bad("invalid UTF-8 headers"))?;
    let mut lines = header_str.split("\r\n");
    let req_line = lines.next().ok_or_else(|| bad("missing request line"))?;
    let mut parts = req_line.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| bad("missing method"))?
        .to_string();
    let target = parts.next().ok_or_else(|| bad("missing target"))?;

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

    let content_length: usize = match headers.get("content-length") {
        Some(raw_len) => raw_len
            .parse::<usize>()
            .map_err(|_| bad("invalid Content-Length header"))?,
        None => 0,
    };
    if content_length > MAX_UPLOAD_BYTES {
        return Err((
            "413 Payload Too Large".to_string(),
            format!("payload exceeds maximum allowed size ({MAX_UPLOAD_BYTES} bytes)"),
        ));
    }

    let mut body = raw[header_end..].to_vec();
    while body.len() < content_length {
        let remaining = content_length - body.len();
        let to_read = remaining.min(chunk.len());
        let n = stream
            .read(&mut chunk[..to_read])
            .map_err(|e| bad(&format!("body read error: {e}")))?;
        if n == 0 {
            return Err(bad("unexpected EOF while reading body"));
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
    handle_encrypt_with_config(req, store, MAX_SESSIONS, Instant::now(), SESSION_TTL)
}

fn handle_encrypt_with_config(
    req: &ParsedRequest,
    store: &SessionStore,
    max_sessions: usize,
    now: Instant,
    ttl: Duration,
) -> Result<String, (String, String)> {
    if req.body.len() > MAX_UPLOAD_BYTES {
        return Err((
            "413 Payload Too Large".into(),
            format!("payload exceeds maximum allowed size ({MAX_UPLOAD_BYTES} bytes)"),
        ));
    }
    let reservation = SlotReservation::reserve(store, max_sessions, now, ttl)?;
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

    reservation.commit(
        session_id,
        LabSession {
            dek,
            vault_id,
            file_id,
            original_filename: filename,
            original_size,
            session_dir,
            decrypted_ready: false,
            last_activity: now,
        },
    )?;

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
    let expired = purge_expired_sessions(&mut guard, Instant::now(), SESSION_TTL);
    let removed = guard.sessions.remove(session_id);
    drop(guard);
    drop(expired);
    drop(removed);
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
    handle_decrypt_at(req, store, Instant::now(), SESSION_TTL)
}

fn handle_decrypt_at(
    req: &ParsedRequest,
    store: &SessionStore,
    now: Instant,
    ttl: Duration,
) -> Result<String, (String, String)> {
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
    let expired = purge_expired_sessions(&mut guard, now, ttl);
    if !expired.is_empty() && !guard.sessions.contains_key(session_id) {
        drop(guard);
        drop(expired);
        return Err((
            "404 Not Found".into(),
            "session not found or expired".into(),
        ));
    }
    let session = match guard.sessions.get_mut(session_id) {
        Some(s) => s,
        None => {
            drop(guard);
            drop(expired);
            return Err((
                "404 Not Found".into(),
                "session not found or expired".into(),
            ));
        }
    };
    session.last_activity = now;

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
    let orig_filename = session.original_filename.clone();
    let orig_size = session.original_size;
    drop(guard);
    drop(expired);

    Ok(format!(
        r#"{{"session_id":"{}","filename":"{}","original_size":{},"recovered_size":{},"authenticated_chunks":{},"round_trip_match":{},"decryption_status":"{}"}}"#,
        json_escape(session_id),
        json_escape(&orig_filename),
        orig_size,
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

fn handle_client(mut stream: TcpStream, store: &SessionStore, cors_allowlist: &[String]) {
    let _ = stream.set_read_timeout(Some(SOCKET_IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(SOCKET_IO_TIMEOUT));
    let req = match read_http_request(&mut stream) {
        Ok(r) => r,
        Err((status, err)) => {
            let _ = write_json_error(&mut stream, &status, &[], &err);
            return;
        }
    };

    let cors_headers = cors_headers_for_origin(
        req.headers.get("origin").map(String::as_str),
        cors_allowlist,
    );

    if req.method == "OPTIONS" {
        let _ = write_response(
            &mut stream,
            "204 No Content",
            "text/plain",
            &cors_headers,
            b"",
        );
        return;
    }

    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/api/health") => {
            let body = health_json();
            let _ = write_response(
                &mut stream,
                "200 OK",
                "application/json",
                &cors_headers,
                body.as_bytes(),
            );
        }
        ("POST", "/api/encrypt") => match handle_encrypt(&req, store) {
            Ok(json) => {
                let _ = write_response(
                    &mut stream,
                    "200 OK",
                    "application/json",
                    &cors_headers,
                    json.as_bytes(),
                );
            }
            Err((status, msg)) => {
                let _ = write_json_error(&mut stream, &status, &cors_headers, &msg);
            }
        },
        ("POST", "/api/decrypt") => match handle_decrypt(&req, store) {
            Ok(json) => {
                let _ = write_response(
                    &mut stream,
                    "200 OK",
                    "application/json",
                    &cors_headers,
                    json.as_bytes(),
                );
            }
            Err((status, msg)) => {
                let _ = write_json_error(&mut stream, &status, &cors_headers, &msg);
            }
        },
        ("GET", "/api/download/qvlt") => {
            let Some(session_id) = req.query.get("session") else {
                let _ = write_json_error(
                    &mut stream,
                    "400 Bad Request",
                    &cors_headers,
                    "missing session",
                );
                return;
            };
            let now = Instant::now();
            let mut guard = match store.lock() {
                Ok(g) => g,
                Err(_) => {
                    let _ = write_json_error(
                        &mut stream,
                        "500 Internal Server Error",
                        &cors_headers,
                        "lock error",
                    );
                    return;
                }
            };
            let expired = purge_expired_sessions(&mut guard, now, SESSION_TTL);
            let Some(session) = guard.sessions.get_mut(session_id) else {
                drop(guard);
                drop(expired);
                let _ = write_json_error(
                    &mut stream,
                    "404 Not Found",
                    &cors_headers,
                    "session not found",
                );
                return;
            };
            session.last_activity = now;
            let qvlt_path = session.session_dir.join("encrypted.qvlt");
            let orig_name = session.original_filename.clone();
            drop(guard);
            drop(expired);
            let Ok(bytes) = fs::read(qvlt_path) else {
                let _ = write_json_error(
                    &mut stream,
                    "404 Not Found",
                    &cors_headers,
                    "encrypted file missing",
                );
                return;
            };
            let stem = Path::new(&orig_name)
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("encrypted");
            let disp = format!("attachment; filename=\"{stem}.qvlt\"");
            let mut headers = cors_headers.clone();
            headers.push(("Content-Disposition", &disp));
            let _ = write_response(
                &mut stream,
                "200 OK",
                "application/octet-stream",
                &headers,
                &bytes,
            );
        }
        ("GET", "/api/download/recovered") => {
            let Some(session_id) = req.query.get("session") else {
                let _ = write_json_error(
                    &mut stream,
                    "400 Bad Request",
                    &cors_headers,
                    "missing session",
                );
                return;
            };
            let now = Instant::now();
            let mut guard = match store.lock() {
                Ok(g) => g,
                Err(_) => {
                    let _ = write_json_error(
                        &mut stream,
                        "500 Internal Server Error",
                        &cors_headers,
                        "lock error",
                    );
                    return;
                }
            };
            let expired = purge_expired_sessions(&mut guard, now, SESSION_TTL);
            let Some(session) = guard.sessions.get_mut(session_id) else {
                drop(guard);
                drop(expired);
                let _ = write_json_error(
                    &mut stream,
                    "404 Not Found",
                    &cors_headers,
                    "session not found",
                );
                return;
            };
            session.last_activity = now;
            if !session.decrypted_ready {
                drop(guard);
                drop(expired);
                let _ = write_json_error(
                    &mut stream,
                    "400 Bad Request",
                    &cors_headers,
                    "file not decrypted yet",
                );
                return;
            }
            let rec_path = session.session_dir.join("recovered.txt");
            let orig_name = session.original_filename.clone();
            drop(guard);
            drop(expired);
            let Ok(bytes) = fs::read(rec_path) else {
                let _ = write_json_error(
                    &mut stream,
                    "404 Not Found",
                    &cors_headers,
                    "recovered file missing",
                );
                return;
            };
            let disp = format!("attachment; filename=\"recovered_{orig_name}\"");
            let mut headers = cors_headers.clone();
            headers.push(("Content-Disposition", &disp));
            let _ = write_response(
                &mut stream,
                "200 OK",
                "text/plain; charset=utf-8",
                &headers,
                &bytes,
            );
        }
        ("POST", "/api/cleanup") => match cleanup_session(&req, store) {
            Ok(body) => {
                let _ = write_response(
                    &mut stream,
                    "200 OK",
                    "application/json",
                    &cors_headers,
                    body.as_bytes(),
                );
            }
            Err((status, msg)) => {
                let _ = write_json_error(&mut stream, &status, &cors_headers, &msg);
            }
        },
        _ => {
            let _ = write_json_error(
                &mut stream,
                "404 Not Found",
                &cors_headers,
                "endpoint not found",
            );
        }
    }
}

fn main() {
    let listen_addr = std::env::var(LISTEN_ADDR_ENV).unwrap_or_else(|_| LISTEN_ADDR.to_owned());
    let cors_allowlist = Arc::new(parse_cors_allowlist(
        &std::env::var(CORS_ORIGINS_ENV).unwrap_or_default(),
    ));
    let listener = TcpListener::bind(&listen_addr).unwrap_or_else(|e| {
        eprintln!("Failed to bind {listen_addr}: {e}");
        std::process::exit(1);
    });
    println!("QuantumVault Live Encryption Lab server listening on http://{listen_addr}");
    println!("Using Rust file_crypto / dek / nonce modules (this lab does not mount FUSE)");

    let store: SessionStore = Arc::new(Mutex::new(SessionState::new()));
    for incoming in listener.incoming() {
        match incoming {
            Ok(stream) => {
                let store_clone = Arc::clone(&store);
                let allowlist_clone = Arc::clone(&cors_allowlist);
                std::thread::spawn(move || handle_client(stream, &store_clone, &allowlist_clone));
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
        let store: SessionStore = Arc::new(Mutex::new(SessionState::new()));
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
        assert!(store.lock().unwrap().sessions.is_empty());
    }

    #[test]
    fn encrypt_api_rejects_oversized_body() {
        let store: SessionStore = Arc::new(Mutex::new(SessionState::new()));
        let req = request("POST", "/api/encrypt", vec![0; MAX_UPLOAD_BYTES + 1]);
        let error = handle_encrypt(&req, &store).unwrap_err();
        assert_eq!(error.0, "413 Payload Too Large");
        assert!(store.lock().unwrap().sessions.is_empty());
    }

    #[test]
    fn cors_is_closed_by_default_and_matches_exact_origins_only() {
        assert!(parse_cors_allowlist("").is_empty());
        assert!(parse_cors_allowlist(" * , ").is_empty());
        assert!(cors_headers_for_origin(Some("https://prajwal-dn.github.io"), &[]).is_empty());

        let allowlist = parse_cors_allowlist("https://prajwal-dn.github.io, http://localhost:5173");
        let allowed = cors_headers_for_origin(Some("https://prajwal-dn.github.io"), &allowlist);
        assert!(allowed.contains(&(
            "Access-Control-Allow-Origin",
            "https://prajwal-dn.github.io"
        )));
        assert!(allowed.contains(&("Vary", "Origin")));
        assert!(allowed.contains(&("Access-Control-Allow-Methods", "GET, POST, OPTIONS")));

        assert!(cors_headers_for_origin(Some("https://evil.example"), &allowlist).is_empty());
        assert!(cors_headers_for_origin(None, &allowlist).is_empty());
    }

    #[test]
    fn session_capacity_enforces_limit_with_429_and_frees_on_cleanup() {
        let store: SessionStore = Arc::new(Mutex::new(SessionState::new()));
        let req = request("POST", "/api/encrypt", b"cap-test".to_vec());
        let mut ids = Vec::new();
        for _ in 0..MAX_SESSIONS {
            let res = handle_encrypt(&req, &store).unwrap();
            ids.push(session_id(&res));
        }

        let err = handle_encrypt(&req, &store).unwrap_err();
        assert_eq!(err.0, "429 Too Many Requests");

        let mut cleanup_req = request("POST", "/api/cleanup", Vec::new());
        cleanup_req
            .query
            .insert("session".to_owned(), ids.pop().unwrap());
        cleanup_session(&cleanup_req, &store).unwrap();

        let res = handle_encrypt(&req, &store).unwrap();
        ids.push(session_id(&res));
        assert_eq!(store.lock().unwrap().sessions.len(), MAX_SESSIONS);
    }

    #[test]
    fn expired_sessions_are_cleaned_without_deleting_active_sessions() {
        let store: SessionStore = Arc::new(Mutex::new(SessionState::new()));
        let t0 = Instant::now();
        let ttl = Duration::from_secs(60);

        let req = request("POST", "/api/encrypt", b"ttl-test".to_vec());
        let id_old = session_id(&handle_encrypt_with_config(&req, &store, 32, t0, ttl).unwrap());
        let id_active = session_id(&handle_encrypt_with_config(&req, &store, 32, t0, ttl).unwrap());

        let old_dir = store
            .lock()
            .unwrap()
            .sessions
            .get(&id_old)
            .unwrap()
            .session_dir
            .clone();
        assert!(old_dir.exists());

        // Touch active session at t0 + 40s
        let mut dec_active = request("POST", "/api/decrypt", Vec::new());
        dec_active
            .query
            .insert("session".to_owned(), id_active.clone());
        handle_decrypt_at(&dec_active, &store, t0 + Duration::from_secs(40), ttl).unwrap();

        // At t0 + 70s, id_old is expired (>=60s) while id_active was active 30s ago
        let mut dec_old = request("POST", "/api/decrypt", Vec::new());
        dec_old.query.insert("session".to_owned(), id_old.clone());
        let err =
            handle_decrypt_at(&dec_old, &store, t0 + Duration::from_secs(70), ttl).unwrap_err();
        assert_eq!(err.0, "404 Not Found");
        assert!(!old_dir.exists());

        let guard = store.lock().unwrap();
        assert!(!guard.sessions.contains_key(&id_old));
        assert!(guard.sessions.contains_key(&id_active));
    }

    #[test]
    fn concurrent_encrypt_requests_cannot_exceed_session_limit() {
        let store: SessionStore = Arc::new(Mutex::new(SessionState::new()));
        let handles: Vec<_> = (0..48)
            .map(|i| {
                let s = Arc::clone(&store);
                std::thread::spawn(move || {
                    let req = request("POST", "/api/encrypt", format!("payload-{i}").into_bytes());
                    handle_encrypt(&req, &s)
                })
            })
            .collect();

        let mut ok_count = 0usize;
        let mut limited_count = 0usize;
        for h in handles {
            match h.join().unwrap() {
                Ok(_) => ok_count += 1,
                Err((status, _)) => {
                    assert_eq!(status, "429 Too Many Requests");
                    limited_count += 1;
                }
            }
        }
        assert_eq!(ok_count, MAX_SESSIONS);
        assert_eq!(limited_count, 16);
        assert_eq!(store.lock().unwrap().sessions.len(), MAX_SESSIONS);
    }

    #[test]
    fn parse_cors_allowlist_normalizes_trailing_slash_and_rejects_paths() {
        let allowlist = parse_cors_allowlist(
            "https://prajwal-dn.github.io/, https://evil.example/path, http://localhost:5173, ftp://bad.example, *",
        );
        assert_eq!(
            allowlist,
            vec![
                "https://prajwal-dn.github.io".to_owned(),
                "http://localhost:5173".to_owned()
            ]
        );
    }

    #[test]
    fn read_http_request_rejects_malformed_and_oversized_content_length() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let h1 = std::thread::spawn(move || {
            let mut client = TcpStream::connect(addr).unwrap();
            client
                .write_all(
                    b"POST /api/encrypt HTTP/1.1\r\nHost: localhost\r\nContent-Length: abc\r\n\r\n",
                )
                .unwrap();
        });
        let (mut s1, _) = listener.accept().unwrap();
        let err1 = read_http_request(&mut s1).err().unwrap();
        assert_eq!(err1.0, "400 Bad Request");
        h1.join().unwrap();

        let h2 = std::thread::spawn(move || {
            let mut client = TcpStream::connect(addr).unwrap();
            let msg = format!(
                "POST /api/encrypt HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n",
                MAX_UPLOAD_BYTES + 1
            );
            client.write_all(msg.as_bytes()).unwrap();
        });
        let (mut s2, _) = listener.accept().unwrap();
        let err2 = read_http_request(&mut s2).err().unwrap();
        assert_eq!(err2.0, "413 Payload Too Large");
        h2.join().unwrap();
    }
}
