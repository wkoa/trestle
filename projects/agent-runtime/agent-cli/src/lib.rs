//! JSONL adapter for a **trusted, host-installed** executable. This adapter
//! limits I/O and lifetime. Sandbox and filesystem policy belong to the host.
use agent_runtime_core::{Cancellation, Capability, ExecutionError, Executor, Request};
use async_trait::async_trait;
use serde_json::Value;
use std::{
    fmt, io,
    path::{Path, PathBuf},
    process::Stdio,
    sync::{Arc, Mutex},
};
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWriteExt, BufReader},
    process::Command,
};

const MAX_INPUT: usize = 256 * 1024;
const MAX_OUTPUT: u64 = 2 * 1024 * 1024;
const MAX_RECORD: usize = 256 * 1024;
const MAX_RECORDS: usize = 4096;
/// Default bounded byte limit for captured child `stderr` diagnostics (`64 KiB`).
pub const DEFAULT_MAX_STDERR: usize = 64 * 1024;

/// The host interprets its selected executable's event schema. Called only
/// after a successful exit with complete, size-limited JSON Lines.
pub type Decode = fn(&[Value]) -> Result<String, ExecutionError>;

/// Successful execution output alongside bounded `stderr` diagnostics and line counters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutionOutput {
    pub output: String,
    pub stderr: String,
    pub stderr_truncated: bool,
    pub lines_read: usize,
    pub records_parsed: usize,
}

/// Detailed subprocess error preserving bounded `stderr`, exit status, and JSONL line context.
///
/// Convert via [`CliExecutionError::kind`] (or `From<CliExecutionError> for ExecutionError`)
/// when propagating across transport-neutral boundaries that must omit raw process diagnostics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliExecutionError {
    Cancelled {
        stderr: String,
        stderr_truncated: bool,
    },
    Timeout {
        stderr: String,
        stderr_truncated: bool,
    },
    Unavailable {
        detail: String,
    },
    ProcessFailed {
        exit_code: Option<i32>,
        stderr: String,
        stderr_truncated: bool,
    },
    Io {
        detail: String,
        stderr: String,
        stderr_truncated: bool,
    },
    InvalidLine {
        line: usize,
        detail: String,
        stderr: String,
        stderr_truncated: bool,
    },
    DecodeFailed {
        reason: ExecutionError,
        stderr: String,
        stderr_truncated: bool,
    },
    TooLarge {
        line: Option<usize>,
        detail: String,
        stderr: String,
        stderr_truncated: bool,
    },
}

impl CliExecutionError {
    /// Maps this diagnostic error to the redacted transport-neutral [`ExecutionError`].
    pub fn kind(&self) -> ExecutionError {
        match self {
            Self::Cancelled { .. } => ExecutionError::Cancelled,
            Self::Timeout { .. } => ExecutionError::Timeout,
            Self::Unavailable { .. } => ExecutionError::Unavailable,
            Self::ProcessFailed { .. } | Self::Io { .. } => ExecutionError::Failed,
            Self::InvalidLine { .. } => ExecutionError::InvalidResult,
            Self::DecodeFailed { reason, .. } => *reason,
            Self::TooLarge { .. } => ExecutionError::TooLarge,
        }
    }

    /// Returns captured bounded `stderr` text, if any.
    pub fn stderr(&self) -> &str {
        match self {
            Self::Unavailable { .. } => "",
            Self::Cancelled { stderr, .. }
            | Self::Timeout { stderr, .. }
            | Self::ProcessFailed { stderr, .. }
            | Self::Io { stderr, .. }
            | Self::InvalidLine { stderr, .. }
            | Self::DecodeFailed { stderr, .. }
            | Self::TooLarge { stderr, .. } => stderr,
        }
    }

    /// Returns `true` if child `stderr` output exceeded the configured capture bound.
    pub fn stderr_truncated(&self) -> bool {
        match self {
            Self::Unavailable { .. } => false,
            Self::Cancelled {
                stderr_truncated, ..
            }
            | Self::Timeout {
                stderr_truncated, ..
            }
            | Self::ProcessFailed {
                stderr_truncated, ..
            }
            | Self::Io {
                stderr_truncated, ..
            }
            | Self::InvalidLine {
                stderr_truncated, ..
            }
            | Self::DecodeFailed {
                stderr_truncated, ..
            }
            | Self::TooLarge {
                stderr_truncated, ..
            } => *stderr_truncated,
        }
    }
}

impl From<CliExecutionError> for ExecutionError {
    fn from(value: CliExecutionError) -> Self {
        value.kind()
    }
}

impl fmt::Display for CliExecutionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cancelled { .. } => write!(f, "execution cancelled"),
            Self::Timeout { .. } => write!(f, "execution timed out"),
            Self::Unavailable { detail } => write!(f, "executor unavailable: {detail}"),
            Self::ProcessFailed {
                exit_code: Some(code),
                ..
            } => write!(f, "process exited with status {code}"),
            Self::ProcessFailed {
                exit_code: None, ..
            } => write!(f, "process terminated by signal"),
            Self::Io { detail, .. } => write!(f, "process I/O error: {detail}"),
            Self::InvalidLine { line, detail, .. } => {
                write!(f, "invalid JSONL record on line {line}: {detail}")
            }
            Self::DecodeFailed { reason, .. } => write!(f, "decoder rejected output: {reason}"),
            Self::TooLarge {
                line: Some(line),
                detail,
                ..
            } => write!(f, "output limit exceeded on line {line}: {detail}"),
            Self::TooLarge {
                line: None, detail, ..
            } => write!(f, "size limit exceeded: {detail}"),
        }
    }
}

impl std::error::Error for CliExecutionError {}

#[derive(Default)]
struct StderrBuffer {
    bytes: Vec<u8>,
    truncated: bool,
}

impl StderrBuffer {
    fn snapshot(&self) -> (String, bool) {
        (
            String::from_utf8_lossy(&self.bytes).into_owned(),
            self.truncated,
        )
    }
}

async fn drain_bounded_stderr<R: AsyncRead + Unpin>(
    mut reader: R,
    limit: usize,
    shared: Arc<Mutex<StderrBuffer>>,
) -> io::Result<()> {
    let mut chunk = [0_u8; 4096];
    loop {
        let n = reader.read(&mut chunk).await?;
        if n == 0 {
            break;
        }
        let mut guard = shared.lock().unwrap_or_else(|e| e.into_inner());
        let remaining = limit.saturating_sub(guard.bytes.len());
        let take = remaining.min(n);
        if take > 0 {
            guard.bytes.extend_from_slice(&chunk[..take]);
        }
        if n > take {
            guard.truncated = true;
        }
    }
    Ok(())
}

/// Program, arguments and directory are configured once by the host. None
/// of these may be populated from an untrusted request or a model response.
#[derive(Clone)]
pub struct JsonlExecutor {
    program: PathBuf,
    argv: Vec<String>,
    root: PathBuf,
    decode: Decode,
    environment: Vec<(String, String)>,
    max_stderr: usize,
}

impl fmt::Debug for JsonlExecutor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JsonlExecutor").finish_non_exhaustive()
    }
}

impl JsonlExecutor {
    /// Require absolute, existing paths. The host supplies an isolated per-run directory.
    pub fn new(
        program: &Path,
        argv: &[&str],
        root: &Path,
        decode: Decode,
    ) -> Result<Self, ExecutionError> {
        if !program.is_absolute() || !program.is_file() || !root.is_absolute() || !root.is_dir() {
            return Err(ExecutionError::Unavailable);
        }
        Ok(Self {
            program: program.to_owned(),
            argv: argv.iter().map(|arg| arg.to_string()).collect(),
            root: root.to_owned(),
            decode,
            environment: Vec::new(),
            max_stderr: DEFAULT_MAX_STDERR,
        })
    }

    /// Child environment starts empty. Supply only explicit non-secret settings.
    pub fn setting(mut self, key: &str, value: &str) -> Self {
        self.environment.push((key.to_string(), value.to_string()));
        self
    }

    /// Overrides the maximum number of `stderr` bytes retained for diagnostics.
    pub fn with_max_stderr(mut self, max_stderr: usize) -> Self {
        self.max_stderr = max_stderr;
        self
    }

    #[cfg(test)]
    fn parse(&self, bytes: &[u8]) -> Result<String, ExecutionError> {
        let mut records = Vec::new();
        for line in bytes.split(|&b| b == b'\n') {
            if line.iter().all(u8::is_ascii_whitespace) {
                continue;
            }
            if line.len() > MAX_RECORD || records.len() >= MAX_RECORDS {
                return Err(ExecutionError::TooLarge);
            }
            let record: Value =
                serde_json::from_slice(line).map_err(|_| ExecutionError::InvalidResult)?;
            if !record.is_object() {
                return Err(ExecutionError::InvalidResult);
            }
            records.push(record);
        }
        let result = (self.decode)(&records)?;
        if result.trim().is_empty() {
            return Err(ExecutionError::InvalidResult);
        }
        Ok(result)
    }

    /// Executes the configured subprocess, streaming `stdout` line-by-line while
    /// capturing bounded `stderr` diagnostics and preserving exit code / line context.
    pub async fn execute_with_diagnostics(
        &self,
        request: &Request,
        stop: Cancellation,
    ) -> Result<ExecutionOutput, CliExecutionError> {
        self.execute_streaming(request, stop, |_| {}).await
    }

    /// Executes the configured subprocess, invoking `on_record` as each valid JSON
    /// object line arrives from `stdout` via a streaming [`BufReader`].
    ///
    /// Note that `on_record` may observe preliminary lines before the process exits;
    /// callers must still treat the returned [`ExecutionOutput`] as authoritative only
    /// when this method returns `Ok`.
    pub async fn execute_streaming<F>(
        &self,
        request: &Request,
        stop: Cancellation,
        mut on_record: F,
    ) -> Result<ExecutionOutput, CliExecutionError>
    where
        F: FnMut(&Value) + Send,
    {
        if stop.is_cancelled() {
            return Err(CliExecutionError::Cancelled {
                stderr: String::new(),
                stderr_truncated: false,
            });
        }
        if request.timeout.is_zero() {
            return Err(CliExecutionError::Timeout {
                stderr: String::new(),
                stderr_truncated: false,
            });
        }
        if request.input.len() > MAX_INPUT {
            return Err(CliExecutionError::TooLarge {
                line: None,
                detail: format!("stdin input exceeded {MAX_INPUT} bytes"),
                stderr: String::new(),
                stderr_truncated: false,
            });
        }

        let mut command = Command::new(&self.program);
        command
            .args(&self.argv)
            .current_dir(&self.root)
            .env_clear()
            .envs(self.environment.iter().map(|(k, v)| (k, v)))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        let mut child = command
            .spawn()
            .map_err(|err| CliExecutionError::Unavailable {
                detail: err.to_string(),
            })?;
        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| CliExecutionError::Unavailable {
                detail: "child stdin unavailable".into(),
            })?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| CliExecutionError::Unavailable {
                detail: "child stdout unavailable".into(),
            })?;
        let stderr = child
            .stderr
            .take()
            .ok_or_else(|| CliExecutionError::Unavailable {
                detail: "child stderr unavailable".into(),
            })?;

        let stderr_buf = Arc::new(Mutex::new(StderrBuffer::default()));
        let stderr_reader_buf = Arc::clone(&stderr_buf);
        let max_stderr = self.max_stderr;

        let work = async {
            // Read stdout and stderr concurrently while writing stdin so neither pipe can deadlock.
            let send = async {
                match stdin.write_all(request.input.as_bytes()).await {
                    Ok(()) => {}
                    // Ignore BrokenPipe if child exited early; child.wait() + stderr capture the true cause.
                    Err(err) if err.kind() == io::ErrorKind::BrokenPipe => {}
                    Err(err) => {
                        let (captured, truncated) = stderr_buf
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .snapshot();
                        return Err(CliExecutionError::Io {
                            detail: format!("failed writing stdin: {err}"),
                            stderr: captured,
                            stderr_truncated: truncated,
                        });
                    }
                }
                drop(stdin);
                Ok::<_, CliExecutionError>(())
            };

            let read_stderr = async {
                drain_bounded_stderr(stderr, max_stderr, stderr_reader_buf)
                    .await
                    .map_err(|err| CliExecutionError::Io {
                        detail: format!("failed reading stderr: {err}"),
                        stderr: String::new(),
                        stderr_truncated: false,
                    })
            };

            let receive_stdout = async {
                let mut reader = BufReader::new(stdout);
                let mut line_buf = Vec::new();
                let mut total_bytes: u64 = 0;
                let mut line_no: usize = 0;
                let mut records = Vec::new();
                let mut first_parse_error: Option<(usize, String)> = None;
                let read_limit = (MAX_RECORD + 1) as u64;

                loop {
                    line_buf.clear();
                    let n = (&mut reader)
                        .take(read_limit)
                        .read_until(b'\n', &mut line_buf)
                        .await
                        .map_err(|err| CliExecutionError::Io {
                            detail: format!("failed reading stdout: {err}"),
                            stderr: String::new(),
                            stderr_truncated: false,
                        })?;
                    if n == 0 {
                        break;
                    }
                    line_no += 1;
                    total_bytes = total_bytes.saturating_add(n as u64);
                    if total_bytes > MAX_OUTPUT {
                        return Err(CliExecutionError::TooLarge {
                            line: Some(line_no),
                            detail: format!("stdout exceeded {MAX_OUTPUT} bytes"),
                            stderr: String::new(),
                            stderr_truncated: false,
                        });
                    }
                    let ended_with_newline = line_buf.ends_with(b"\n");
                    let content_len = if ended_with_newline {
                        line_buf.len().saturating_sub(1)
                    } else {
                        line_buf.len()
                    };
                    if content_len > MAX_RECORD {
                        return Err(CliExecutionError::TooLarge {
                            line: Some(line_no),
                            detail: format!("line {line_no} exceeded {MAX_RECORD} bytes"),
                            stderr: String::new(),
                            stderr_truncated: false,
                        });
                    }
                    let slice = &line_buf[..content_len];
                    if slice.iter().all(u8::is_ascii_whitespace) {
                        continue;
                    }
                    if first_parse_error.is_none() {
                        if records.len() >= MAX_RECORDS {
                            return Err(CliExecutionError::TooLarge {
                                line: Some(line_no),
                                detail: format!("stdout exceeded {MAX_RECORDS} JSONL records"),
                                stderr: String::new(),
                                stderr_truncated: false,
                            });
                        }
                        match serde_json::from_slice::<Value>(slice) {
                            Ok(record) if record.is_object() => {
                                on_record(&record);
                                records.push(record);
                            }
                            Ok(_) => {
                                first_parse_error =
                                    Some((line_no, "JSONL record must be a JSON object".into()));
                            }
                            Err(err) => {
                                first_parse_error = Some((line_no, err.to_string()));
                            }
                        }
                    }
                }

                Ok::<_, CliExecutionError>((records, line_no, first_parse_error))
            };

            let ((), (), (records, lines_read, first_parse_error)) =
                tokio::try_join!(send, read_stderr, receive_stdout)?;

            let status = child.wait().await.map_err(|err| {
                let (captured, truncated) = stderr_buf
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .snapshot();
                CliExecutionError::Io {
                    detail: format!("failed waiting for child: {err}"),
                    stderr: captured,
                    stderr_truncated: truncated,
                }
            })?;

            let (captured_stderr, stderr_truncated) = stderr_buf
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .snapshot();

            if !status.success() {
                return Err(CliExecutionError::ProcessFailed {
                    exit_code: status.code(),
                    stderr: captured_stderr,
                    stderr_truncated,
                });
            }

            if let Some((line, detail)) = first_parse_error {
                return Err(CliExecutionError::InvalidLine {
                    line,
                    detail,
                    stderr: captured_stderr,
                    stderr_truncated,
                });
            }

            let records_parsed = records.len();
            let decoded =
                (self.decode)(&records).map_err(|reason| CliExecutionError::DecodeFailed {
                    reason,
                    stderr: captured_stderr.clone(),
                    stderr_truncated,
                })?;
            if decoded.trim().is_empty() {
                return Err(CliExecutionError::DecodeFailed {
                    reason: ExecutionError::InvalidResult,
                    stderr: captured_stderr,
                    stderr_truncated,
                });
            }

            Ok(ExecutionOutput {
                output: decoded,
                stderr: captured_stderr,
                stderr_truncated,
                lines_read,
                records_parsed,
            })
        };

        let outcome = tokio::select! {
            biased;
            () = stop.cancelled() => {
                let (captured, truncated) =
                    stderr_buf.lock().unwrap_or_else(|e| e.into_inner()).snapshot();
                Err(CliExecutionError::Cancelled {
                    stderr: captured,
                    stderr_truncated: truncated,
                })
            }
            result = tokio::time::timeout(request.timeout, work) => match result {
                Ok(inner) => inner.map_err(|err| attach_stderr(err, &stderr_buf)),
                Err(_) => {
                    let (captured, truncated) =
                        stderr_buf.lock().unwrap_or_else(|e| e.into_inner()).snapshot();
                    Err(CliExecutionError::Timeout {
                        stderr: captured,
                        stderr_truncated: truncated,
                    })
                }
            },
        };

        if outcome.is_err() {
            // Do not leave a paused worker or an unreaped direct child.
            let _ = child.kill().await;
        }
        outcome
    }
}

fn attach_stderr(err: CliExecutionError, shared: &Mutex<StderrBuffer>) -> CliExecutionError {
    let (captured, truncated) = shared.lock().unwrap_or_else(|e| e.into_inner()).snapshot();
    match err {
        CliExecutionError::Io {
            detail,
            stderr,
            stderr_truncated,
        } if stderr.is_empty() => CliExecutionError::Io {
            detail,
            stderr: captured,
            stderr_truncated: stderr_truncated || truncated,
        },
        CliExecutionError::TooLarge {
            line,
            detail,
            stderr,
            stderr_truncated,
        } if stderr.is_empty() => CliExecutionError::TooLarge {
            line,
            detail,
            stderr: captured,
            stderr_truncated: stderr_truncated || truncated,
        },
        other => other,
    }
}

#[async_trait]
impl Executor for JsonlExecutor {
    fn capabilities(&self) -> &[Capability] {
        &[Capability::Draft, Capability::ReadSelectedSources]
    }
    async fn execute(
        &self,
        request: &Request,
        stop: Cancellation,
    ) -> Result<String, ExecutionError> {
        self.execute_with_diagnostics(request, stop)
            .await
            .map(|out| out.output)
            .map_err(|err| err.kind())
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use agent_runtime_core::Attempt;
    use std::{num::NonZeroU32, time::Duration};
    use uuid::Uuid;

    fn decode(records: &[Value]) -> Result<String, ExecutionError> {
        records
            .last()
            .and_then(|v| v["text"].as_str())
            .map(String::from)
            .ok_or(ExecutionError::InvalidResult)
    }

    // A fixed local fixture with no network access and no real model dependency.
    fn fixture(source: &str) -> Result<JsonlExecutor, ExecutionError> {
        JsonlExecutor::new(
            Path::new("/bin/sh"),
            &["-c", source],
            &std::env::temp_dir(),
            decode,
        )
    }
    fn request() -> Request {
        Request {
            attempt: Attempt {
                run_id: Uuid::new_v4(),
                number: NonZeroU32::MIN,
            },
            input: "selected source\n".into(),
            timeout: Duration::from_secs(2),
        }
    }

    #[tokio::test]
    async fn stdin_events_exit_and_limits() -> Result<(), ExecutionError> {
        let r = request();
        let ok = fixture("read -r text; printf '%s\\n' '{}' '{\"text\":\"candidate\"}'")?;
        assert_eq!(ok.execute(&r, Cancellation::default()).await?, "candidate");
        for (script, expected) in [
            ("printf 'invalid'; exit 0", ExecutionError::InvalidResult),
            ("exit 1", ExecutionError::Failed),
            ("printf '{}'", ExecutionError::InvalidResult),
        ] {
            let cmd = fixture(&format!("read -r text; {script}"))?;
            assert_eq!(
                cmd.execute(&r, Cancellation::default()).await,
                Err(expected)
            );
        }
        assert_eq!(
            ok.parse(&vec![b'x'; MAX_RECORD + 1]),
            Err(ExecutionError::TooLarge)
        );
        Ok(())
    }

    #[tokio::test]
    async fn timeout_and_cancellation_reap_worker() -> Result<(), ExecutionError> {
        let worker = fixture("exec /bin/sleep 10")?;
        let mut req = request();
        req.timeout = Duration::from_millis(40);
        assert_eq!(
            worker.execute(&req, Cancellation::default()).await,
            Err(ExecutionError::Timeout)
        );
        let cancel = Cancellation::default();
        let trigger = cancel.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            trigger.cancel()
        });
        assert_eq!(
            worker.execute(&request(), cancel).await,
            Err(ExecutionError::Cancelled)
        );
        Ok(())
    }

    #[tokio::test]
    async fn diagnostics_capture_bounded_stderr_exit_code_line_context_and_streaming(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let r = request();

        // 1. Streaming line-by-line delivery + bounded stderr capture on success.
        let ok = fixture(
            "read -r text; printf 'warn-line\\n' >&2; printf '{\"step\":1}\\n{\"text\":\"done\"}\\n'",
        )?;
        let mut streamed = Vec::new();
        let output = ok
            .execute_streaming(&r, Cancellation::default(), |record| {
                streamed.push(record.clone());
            })
            .await?;
        assert_eq!(output.output, "done");
        assert_eq!(output.stderr, "warn-line\n");
        assert!(!output.stderr_truncated);
        assert_eq!(output.lines_read, 2);
        assert_eq!(output.records_parsed, 2);
        assert_eq!(streamed.len(), 2);

        // 2. Non-zero exit preserves exact exit_code and bounded stderr even with truncation.
        let failing = fixture("printf '0123456789abcdefghij' >&2; exit 7")?.with_max_stderr(10);
        let err = failing
            .execute_with_diagnostics(&r, Cancellation::default())
            .await
            .err()
            .ok_or("expected failure")?;
        assert_eq!(err.kind(), ExecutionError::Failed);
        assert!(matches!(
            err,
            CliExecutionError::ProcessFailed {
                exit_code: Some(7),
                ref stderr,
                stderr_truncated: true,
            } if stderr == "0123456789"
        ));

        // 3. Malformed JSON line reports exact 1-based line number and captured stderr.
        let bad_line = fixture(
            "read -r text; printf 'parser-hint\\n' >&2; printf '{\"ok\":1}\\nnot-json\\n'",
        )?;
        let line_err = bad_line
            .execute_with_diagnostics(&r, Cancellation::default())
            .await
            .err()
            .ok_or("expected invalid line")?;
        assert_eq!(line_err.kind(), ExecutionError::InvalidResult);
        assert!(matches!(
            line_err,
            CliExecutionError::InvalidLine {
                line: 2,
                ref stderr,
                stderr_truncated: false,
                ..
            } if stderr == "parser-hint\n"
        ));
        Ok(())
    }
}
