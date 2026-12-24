//! JSONL adapter for a **trusted, host-installed** executable. This adapter
//! limits I/O and lifetime. Sandbox and filesystem policy belong to the host.
use agent_runtime_core::{Cancellation, Capability, ExecutionError, Executor, Request};
use async_trait::async_trait;
use serde_json::Value;
use std::{
    fmt,
    path::{Path, PathBuf},
    process::Stdio,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    process::Command,
};

const MAX_INPUT: usize = 256 * 1024;
const MAX_OUTPUT: u64 = 2 * 1024 * 1024;
const MAX_RECORD: usize = 256 * 1024;

/// The host interprets its selected executable's event schema. Called only
/// after a successful exit with complete, size-limited JSON Lines.
pub type Decode = fn(&[Value]) -> Result<String, ExecutionError>;

/// Program, arguments and directory are configured once by the host. None
/// of these may be populated from an untrusted request or a model response.
#[derive(Clone)]
pub struct JsonlExecutor {
    program: PathBuf,
    argv: Vec<String>,
    root: PathBuf,
    decode: Decode,
    environment: Vec<(String, String)>,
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
        })
    }

    /// Child environment starts empty. Supply only explicit non-secret settings.
    pub fn setting(mut self, key: &str, value: &str) -> Self {
        self.environment.push((key.to_string(), value.to_string()));
        self
    }

    fn parse(&self, bytes: &[u8]) -> Result<String, ExecutionError> {
        let mut records = Vec::new();
        for line in bytes.split(|&b| b == b'\n') {
            if line.iter().all(u8::is_ascii_whitespace) {
                continue;
            }
            if line.len() > MAX_RECORD || records.len() >= 4096 {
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
        if stop.is_cancelled() {
            return Err(ExecutionError::Cancelled);
        }
        if request.timeout.is_zero() {
            return Err(ExecutionError::Timeout);
        }
        if request.input.len() > MAX_INPUT {
            return Err(ExecutionError::TooLarge);
        }
        let mut command = Command::new(&self.program);
        command
            .args(&self.argv)
            .current_dir(&self.root)
            .env_clear()
            .envs(self.environment.iter().map(|(k, v)| (k, v)))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        let mut child = command.spawn().map_err(|_| ExecutionError::Unavailable)?;
        let mut stdin = child.stdin.take().ok_or(ExecutionError::Unavailable)?;
        let stdout = child.stdout.take().ok_or(ExecutionError::Unavailable)?;
        let work = async {
            // Read while writing, so an early progress event cannot deadlock a large prompt.
            let send = async {
                stdin
                    .write_all(request.input.as_bytes())
                    .await
                    .map_err(|_| ExecutionError::Failed)?;
                drop(stdin);
                Ok::<_, ExecutionError>(())
            };
            let receive = async {
                let mut bytes = Vec::new();
                stdout
                    .take(MAX_OUTPUT + 1)
                    .read_to_end(&mut bytes)
                    .await
                    .map_err(|_| ExecutionError::Failed)?;
                if bytes.len() as u64 > MAX_OUTPUT {
                    return Err(ExecutionError::TooLarge);
                }
                Ok(bytes)
            };
            let (_, bytes) = tokio::try_join!(send, receive)?;
            if !child
                .wait()
                .await
                .map_err(|_| ExecutionError::Failed)?
                .success()
            {
                return Err(ExecutionError::Failed);
            }
            self.parse(&bytes)
        };
        let outcome = tokio::select! {
            biased;
            ()=stop.cancelled()=>Err(ExecutionError::Cancelled),
            result=tokio::time::timeout(request.timeout,work)=>result.unwrap_or(Err(ExecutionError::Timeout)),
        };
        if outcome.is_err() {
            // Do not leave a paused worker or an unreaped direct child.
            let _ = child.kill().await;
        }
        outcome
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
}
