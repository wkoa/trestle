//! Bounded streaming HTTP/1.1 client and server implementing LocalSend Protocol v2
//! endpoints over any `tokio::io::AsyncRead + AsyncWrite + Unpin` transport.

use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use chrono::Utc;
use ferry_proto::{
    DeviceAnnouncement, DeviceInfo, FerryError, PrepareUploadRequest, PrepareUploadResponse,
    ReceiveSessionManager, SessionSummary,
};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;
use uuid::Uuid;

use crate::LanError;

const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_JSON_BODY_BYTES: usize = 256 * 1024;
const STREAM_CHUNK_BYTES: usize = 16 * 1024;

/// Decision returned by a host [`ConsentHandler`] upon receiving `prepare-upload`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConsentDecision {
    /// Approve all requested files in the session.
    ApproveAll,
    /// Reject the session with a human-readable reason.
    Reject(String),
}

/// Callback invoked by [`FerryServer`] before issuing single-use upload tokens.
pub trait ConsentHandler: Send + Sync {
    fn decide(&self, summary: &SessionSummary) -> ConsentDecision;
}

/// Simple callback that approves every valid session (intended for tests and trusted PIN flows).
#[derive(Debug, Default, Clone, Copy)]
pub struct AutoApproveConsent;

impl ConsentHandler for AutoApproveConsent {
    fn decide(&self, _summary: &SessionSummary) -> ConsentDecision {
        ConsentDecision::ApproveAll
    }
}

/// Record of a file verified and atomically committed to the receive directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceivedFile {
    pub session_id: String,
    pub file_id: String,
    pub saved_path: PathBuf,
    pub size_bytes: u64,
    pub sha256_hex: String,
}

/// Shared state for a LocalSend v2 compatible receive server.
pub struct FerryServer {
    local_info: DeviceAnnouncement,
    receive_dir: PathBuf,
    sessions: Arc<Mutex<ReceiveSessionManager>>,
    consent: Arc<dyn ConsentHandler>,
    received_files: Arc<Mutex<Vec<ReceivedFile>>>,
}

impl fmt::Debug for FerryServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FerryServer")
            .field("local_alias", &self.local_info.alias)
            .field("receive_dir", &self.receive_dir)
            .finish_non_exhaustive()
    }
}

impl FerryServer {
    /// Creates a new [`FerryServer`] storing received files under `receive_dir`.
    pub fn new(
        local_info: DeviceAnnouncement,
        receive_dir: impl Into<PathBuf>,
        sessions: ReceiveSessionManager,
        consent: Arc<dyn ConsentHandler>,
    ) -> Result<Self, LanError> {
        local_info.validate()?;
        let receive_dir = receive_dir.into();
        fs::create_dir_all(&receive_dir)?;
        Ok(Self {
            local_info,
            receive_dir,
            sessions: Arc::new(Mutex::new(sessions)),
            consent,
            received_files: Arc::new(Mutex::new(Vec::new())),
        })
    }

    /// Returns a snapshot of all files successfully verified and committed so far.
    pub async fn received_files(&self) -> Vec<ReceivedFile> {
        self.received_files.lock().await.clone()
    }

    /// Serves a single HTTP/1.1 connection over any async stream (plaintext TCP or TLS wrapper).
    pub async fn serve_stream<S>(&self, stream: S) -> Result<(), LanError>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let mut reader = BufReader::new(stream);
        let Some(head) = read_http_head(&mut reader).await? else {
            return Ok(());
        };
        let (path, query) = split_path_query(&head.target);

        let response = match (head.method.as_str(), path) {
            ("GET", "/api/localsend/v2/info") => {
                let info = DeviceInfo::from(&self.local_info);
                json_response(200, "OK", &info)?
            }
            ("POST", "/api/localsend/v2/register") => {
                let body = read_bounded_body(&mut reader, head.content_length, MAX_JSON_BODY_BYTES)
                    .await?;
                let ann: DeviceAnnouncement = serde_json::from_slice(&body)?;
                ann.validate()?;
                let info = DeviceInfo::from(&self.local_info);
                json_response(200, "OK", &info)?
            }
            ("POST", "/api/localsend/v2/prepare-upload") => {
                let body = read_bounded_body(&mut reader, head.content_length, MAX_JSON_BODY_BYTES)
                    .await?;
                let req: PrepareUploadRequest = serde_json::from_slice(&body)?;
                let pin = query.get("pin").map(String::as_str);
                self.handle_prepare_upload(req, pin).await?
            }
            ("POST", "/api/localsend/v2/upload") => {
                self.handle_upload(&mut reader, &query, head.content_length)
                    .await?
            }
            ("POST", "/api/localsend/v2/cancel") => {
                if let Some(session_id) = query.get("sessionId") {
                    let mut mgr = self.sessions.lock().await;
                    let _ = mgr.cancel_session(session_id);
                }
                text_response(200, "OK", "cancelled")
            }
            _ => text_response(404, "Not Found", "unknown endpoint"),
        };

        let mut inner = reader.into_inner();
        inner.write_all(&response).await?;
        inner.flush().await?;
        Ok(())
    }

    /// Runs an accept loop on `listener` until `max_connections` requests are handled (or forever if `None`).
    pub async fn serve_tcp_listener(
        self: Arc<Self>,
        listener: TcpListener,
        max_connections: Option<usize>,
    ) -> Result<(), LanError> {
        let mut handled: usize = 0;
        loop {
            if let Some(limit) = max_connections {
                if handled >= limit {
                    return Ok(());
                }
            }
            let (stream, _) = listener.accept().await?;
            handled += 1;
            let server = Arc::clone(&self);
            tokio::spawn(async move {
                let _ = server.serve_stream(stream).await;
            });
        }
    }

    async fn handle_prepare_upload(
        &self,
        req: PrepareUploadRequest,
        pin: Option<&str>,
    ) -> Result<Vec<u8>, LanError> {
        let now = Utc::now();
        let summary = {
            let mut mgr = self.sessions.lock().await;
            match mgr.prepare_upload(req, pin, now) {
                Ok(s) => s,
                Err(FerryError::PinRejected | FerryError::PinLockedOut) => {
                    return Ok(text_response(401, "Unauthorized", "invalid PIN"));
                }
                Err(err) => {
                    return Ok(text_response(400, "Bad Request", &err.to_string()));
                }
            }
        };

        match self.consent.decide(&summary) {
            ConsentDecision::ApproveAll => {
                let mut mgr = self.sessions.lock().await;
                match mgr.approve_session(&summary.session_id, None, Utc::now()) {
                    Ok(resp) => json_response(200, "OK", &resp),
                    Err(err) => Ok(text_response(403, "Forbidden", &err.to_string())),
                }
            }
            ConsentDecision::Reject(reason) => {
                let mut mgr = self.sessions.lock().await;
                let _ = mgr.cancel_session(&summary.session_id);
                Ok(text_response(403, "Forbidden", &reason))
            }
        }
    }

    async fn handle_upload<S: AsyncRead + Unpin>(
        &self,
        reader: &mut BufReader<S>,
        query: &BTreeMap<String, String>,
        content_length: u64,
    ) -> Result<Vec<u8>, LanError> {
        let (Some(session_id), Some(file_id), Some(token)) = (
            query.get("sessionId"),
            query.get("fileId"),
            query.get("token"),
        ) else {
            return Ok(text_response(
                400,
                "Bad Request",
                "missing sessionId, fileId, or token",
            ));
        };

        let plan = {
            let mut mgr = self.sessions.lock().await;
            match mgr.authorize_upload(session_id, file_id, token, Utc::now()) {
                Ok(p) => p,
                Err(FerryError::InvalidUploadToken) => {
                    return Ok(text_response(403, "Forbidden", "invalid upload token"));
                }
                Err(err) => {
                    return Ok(text_response(400, "Bad Request", &err.to_string()));
                }
            }
        };

        if content_length != plan.expected_size {
            return Ok(text_response(
                400,
                "Bad Request",
                "Content-Length does not match declared file size",
            ));
        }

        let tmp_name = format!(".{}.ferry.tmp", Uuid::new_v4());
        let tmp_path = self.receive_dir.join(tmp_name);
        let stream_result = stream_to_temp_file(reader, &tmp_path, content_length).await;
        let (written, sha256_hex) = match stream_result {
            Ok(pair) => pair,
            Err(err) => {
                let _ = fs::remove_file(&tmp_path);
                return Ok(text_response(400, "Bad Request", &err.to_string()));
            }
        };

        {
            let mut mgr = self.sessions.lock().await;
            if let Err(err) = mgr.mark_file_completed(session_id, file_id, written, &sha256_hex) {
                let _ = fs::remove_file(&tmp_path);
                return Ok(text_response(400, "Bad Request", &err.to_string()));
            }
        }

        let final_path = choose_non_clobbering_path(&self.receive_dir, &plan.safe_file_name)?;
        if let Err(err) = fs::rename(&tmp_path, &final_path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(LanError::Io(err));
        }

        self.received_files.lock().await.push(ReceivedFile {
            session_id: session_id.clone(),
            file_id: file_id.clone(),
            saved_path: final_path,
            size_bytes: written,
            sha256_hex,
        });
        Ok(text_response(200, "OK", "uploaded"))
    }
}

/// Async LocalSend v2 HTTP/1.1 client for sending discovery info, preparing sessions,
/// and streaming files to a peer.
#[derive(Debug, Clone)]
pub struct FerryClient {
    target: SocketAddr,
}

impl FerryClient {
    /// Creates a client targeting `target`.
    pub fn new(target: SocketAddr) -> Self {
        Self { target }
    }

    /// Calls `GET /api/localsend/v2/info`.
    pub async fn fetch_info(&self) -> Result<DeviceInfo, LanError> {
        let mut stream = TcpStream::connect(self.target).await?;
        let req = format!(
            "GET /api/localsend/v2/info HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
            self.target
        );
        stream.write_all(req.as_bytes()).await?;
        stream.flush().await?;
        let (status, body) = read_http_response(&mut stream).await?;
        if status != 200 {
            return Err(LanError::RemoteStatus {
                status,
                body: String::from_utf8_lossy(&body).into_owned(),
            });
        }
        Ok(serde_json::from_slice(&body)?)
    }

    /// Calls `POST /api/localsend/v2/prepare-upload` with an optional PIN.
    pub async fn prepare_upload(
        &self,
        request: &PrepareUploadRequest,
        pin: Option<&str>,
    ) -> Result<PrepareUploadResponse, LanError> {
        let payload = serde_json::to_vec(request)?;
        let path = match pin {
            Some(p) => format!("/api/localsend/v2/prepare-upload?pin={p}"),
            None => "/api/localsend/v2/prepare-upload".to_string(),
        };
        let mut stream = TcpStream::connect(self.target).await?;
        let header = format!(
            "POST {path} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            self.target,
            payload.len()
        );
        stream.write_all(header.as_bytes()).await?;
        stream.write_all(&payload).await?;
        stream.flush().await?;

        let (status, body) = read_http_response(&mut stream).await?;
        if status != 200 {
            return Err(LanError::RemoteStatus {
                status,
                body: String::from_utf8_lossy(&body).into_owned(),
            });
        }
        Ok(serde_json::from_slice(&body)?)
    }

    /// Streams `bytes` to `POST /api/localsend/v2/upload` using the issued single-use token.
    pub async fn upload_bytes(
        &self,
        session_id: &str,
        file_id: &str,
        token: &str,
        bytes: &[u8],
    ) -> Result<(), LanError> {
        let path = format!(
            "/api/localsend/v2/upload?sessionId={session_id}&fileId={file_id}&token={token}"
        );
        let mut stream = TcpStream::connect(self.target).await?;
        let header = format!(
            "POST {path} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            self.target,
            bytes.len()
        );
        stream.write_all(header.as_bytes()).await?;
        for chunk in bytes.chunks(STREAM_CHUNK_BYTES) {
            stream.write_all(chunk).await?;
        }
        stream.flush().await?;

        let (status, body) = read_http_response(&mut stream).await?;
        if status != 200 {
            return Err(LanError::RemoteStatus {
                status,
                body: String::from_utf8_lossy(&body).into_owned(),
            });
        }
        Ok(())
    }

    /// Calls `POST /api/localsend/v2/cancel?sessionId=...`.
    pub async fn cancel_session(&self, session_id: &str) -> Result<(), LanError> {
        let path = format!("/api/localsend/v2/cancel?sessionId={session_id}");
        let mut stream = TcpStream::connect(self.target).await?;
        let req = format!(
            "POST {path} HTTP/1.1\r\nHost: {}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            self.target
        );
        stream.write_all(req.as_bytes()).await?;
        stream.flush().await?;
        let (status, body) = read_http_response(&mut stream).await?;
        if status != 200 {
            return Err(LanError::RemoteStatus {
                status,
                body: String::from_utf8_lossy(&body).into_owned(),
            });
        }
        Ok(())
    }
}

struct HttpHead {
    method: String,
    target: String,
    content_length: u64,
}

async fn read_http_head<S: AsyncRead + Unpin>(
    reader: &mut BufReader<S>,
) -> Result<Option<HttpHead>, LanError> {
    let mut total_read = 0usize;
    let mut request_line = String::new();
    let n = reader.read_line(&mut request_line).await?;
    if n == 0 {
        return Ok(None);
    }
    total_read += n;
    if total_read > MAX_HEADER_BYTES {
        return Err(LanError::Http("HTTP header exceeds limit".into()));
    }
    let mut parts = request_line.split_whitespace();
    let (Some(method), Some(target), Some(_version)) = (parts.next(), parts.next(), parts.next())
    else {
        return Err(LanError::Http("malformed HTTP request line".into()));
    };

    let mut content_length: u64 = 0;
    loop {
        let mut line = String::new();
        let bytes = reader.read_line(&mut line).await?;
        if bytes == 0 {
            break;
        }
        total_read += bytes;
        if total_read > MAX_HEADER_BYTES {
            return Err(LanError::Http("HTTP headers exceed limit".into()));
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((name, value)) = trimmed.split_once(':') {
            if name.trim().eq_ignore_ascii_case("content-length") {
                content_length = value
                    .trim()
                    .parse::<u64>()
                    .map_err(|_| LanError::Http("invalid Content-Length header".into()))?;
            }
        }
    }

    Ok(Some(HttpHead {
        method: method.to_string(),
        target: target.to_string(),
        content_length,
    }))
}

async fn read_bounded_body<S: AsyncRead + Unpin>(
    reader: &mut BufReader<S>,
    content_length: u64,
    max_bytes: usize,
) -> Result<Vec<u8>, LanError> {
    let len = usize::try_from(content_length)
        .map_err(|_| LanError::Http("body size overflows usize".into()))?;
    if len > max_bytes {
        return Err(LanError::Http(
            "JSON body exceeds maximum allowed size".into(),
        ));
    }
    let mut buf = vec![0_u8; len];
    reader.read_exact(&mut buf).await?;
    Ok(buf)
}

async fn stream_to_temp_file<S: AsyncRead + Unpin>(
    reader: &mut BufReader<S>,
    tmp_path: &Path,
    expected_len: u64,
) -> Result<(u64, String), LanError> {
    let mut opts = OpenOptions::new();
    let mut file = opts.write(true).create_new(true).open(tmp_path)?;
    let mut hasher = Sha256::new();
    let mut remaining = expected_len;
    let mut buf = [0_u8; STREAM_CHUNK_BYTES];
    let mut total_written: u64 = 0;

    while remaining > 0 {
        let to_read =
            usize::try_from(remaining.min(STREAM_CHUNK_BYTES as u64)).unwrap_or(STREAM_CHUNK_BYTES);
        let n = reader.read(&mut buf[..to_read]).await?;
        if n == 0 {
            return Err(LanError::Http(
                "unexpected EOF while streaming upload".into(),
            ));
        }
        file.write_all(&buf[..n])?;
        hasher.update(&buf[..n]);
        let n_u64 = u64::try_from(n).unwrap_or(0);
        total_written = total_written.saturating_add(n_u64);
        remaining = remaining.saturating_sub(n_u64);
    }
    file.sync_all()?;
    Ok((total_written, hex::encode(hasher.finalize())))
}

async fn read_http_response<S: AsyncRead + Unpin>(
    stream: &mut S,
) -> Result<(u16, Vec<u8>), LanError> {
    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    let n = reader.read_line(&mut status_line).await?;
    if n == 0 {
        return Err(LanError::Http("empty HTTP response".into()));
    }
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| LanError::Http("malformed HTTP status line".into()))?;

    let mut content_length: Option<u64> = None;
    let mut header_bytes = n;
    loop {
        let mut line = String::new();
        let read = reader.read_line(&mut line).await?;
        if read == 0 {
            break;
        }
        header_bytes += read;
        if header_bytes > MAX_HEADER_BYTES {
            return Err(LanError::Http("response headers exceed limit".into()));
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((name, value)) = trimmed.split_once(':') {
            if name.trim().eq_ignore_ascii_case("content-length") {
                content_length = Some(
                    value
                        .trim()
                        .parse::<u64>()
                        .map_err(|_| LanError::Http("invalid response Content-Length".into()))?,
                );
            }
        }
    }

    let body = match content_length {
        Some(len) => read_bounded_body(&mut reader, len, MAX_JSON_BODY_BYTES).await?,
        None => {
            let mut buf = Vec::new();
            let mut limited = reader.take((MAX_JSON_BODY_BYTES + 1) as u64);
            limited.read_to_end(&mut buf).await?;
            if buf.len() > MAX_JSON_BODY_BYTES {
                return Err(LanError::Http("response body exceeds limit".into()));
            }
            buf
        }
    };
    Ok((status, body))
}

fn split_path_query(target: &str) -> (&str, BTreeMap<String, String>) {
    let Some((path, raw_query)) = target.split_once('?') else {
        return (target, BTreeMap::new());
    };
    let mut params = BTreeMap::new();
    for pair in raw_query.split('&') {
        if pair.is_empty() {
            continue;
        }
        if let Some((k, v)) = pair.split_once('=') {
            params.insert(percent_decode(k), percent_decode(v));
        }
    }
    (path, params)
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut idx = 0;
    while idx < bytes.len() {
        if bytes[idx] == b'%' && idx + 2 < bytes.len() {
            if let Ok(hex_str) = std::str::from_utf8(&bytes[idx + 1..idx + 3]) {
                if let Ok(val) = u8::from_str_radix(hex_str, 16) {
                    out.push(val);
                    idx += 3;
                    continue;
                }
            }
        }
        out.push(bytes[idx]);
        idx += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn choose_non_clobbering_path(dir: &Path, safe_name: &str) -> Result<PathBuf, LanError> {
    let direct = dir.join(safe_name);
    if !direct.exists() {
        return Ok(direct);
    }
    let (stem, ext) = match safe_name.rsplit_once('.') {
        Some((s, e)) if !s.is_empty() => (s, Some(e)),
        _ => (safe_name, None),
    };
    for suffix in 1_u32..=10_000 {
        let candidate_name = match ext {
            Some(e) => format!("{stem}-{suffix}.{e}"),
            None => format!("{stem}-{suffix}"),
        };
        let candidate = dir.join(candidate_name);
        if !candidate.exists() {
            return Ok(candidate);
        }
    }
    Err(LanError::Http(
        "could not allocate non-clobbering destination filename".into(),
    ))
}

fn json_response<T: serde::Serialize>(
    status: u16,
    reason: &str,
    payload: &T,
) -> Result<Vec<u8>, LanError> {
    let body = serde_json::to_vec(payload)?;
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let mut out = Vec::with_capacity(head.len() + body.len());
    out.extend_from_slice(head.as_bytes());
    out.extend_from_slice(&body);
    Ok(out)
}

fn text_response(status: u16, reason: &str, msg: &str) -> Vec<u8> {
    let body = msg.as_bytes();
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let mut out = Vec::with_capacity(head.len() + body.len());
    out.extend_from_slice(head.as_bytes());
    out.extend_from_slice(body);
    out
}
