use std::io::Read;
use std::path::Path;
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use ephor_core::scanner::EngineError;

const CANCEL_POLL_INTERVAL: Duration = Duration::from_millis(25);

/// Spawns `cmd`, drains stdout and stderr concurrently, and kills the full process tree
/// immediately if `cancel` flips `true`.
pub(crate) fn run_cancellable_output(
    cmd: &mut Command,
    binary: &Path,
    cancel: Option<&AtomicBool>,
) -> Result<Output, EngineError> {
    if cancel.is_some_and(|flag| flag.load(Ordering::Relaxed)) {
        return Err(EngineError::ExecutionFailed("cancelled".to_string()));
    }

    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd.spawn().map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            EngineError::MissingBinary {
                binary: binary.display().to_string(),
            }
        } else {
            EngineError::ExecutionFailed(err.to_string())
        }
    })?;

    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();

    let stdout_thread = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(ref mut pipe) = stdout_pipe {
            let _ = pipe.read_to_end(&mut buf);
        }
        buf
    });
    let stderr_thread = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(ref mut pipe) = stderr_pipe {
            let _ = pipe.read_to_end(&mut buf);
        }
        buf
    });

    let status = match cancel {
        None => child
            .wait()
            .map_err(|err| EngineError::ExecutionFailed(err.to_string()))?,
        Some(flag) => loop {
            if flag.load(Ordering::Relaxed) {
                kill_child_tree(&mut child);
                let _ = stdout_thread.join();
                let _ = stderr_thread.join();
                return Err(EngineError::ExecutionFailed("cancelled".to_string()));
            }
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) => std::thread::sleep(CANCEL_POLL_INTERVAL),
                Err(err) => {
                    kill_child_tree(&mut child);
                    let _ = stdout_thread.join();
                    let _ = stderr_thread.join();
                    return Err(EngineError::ExecutionFailed(err.to_string()));
                }
            }
        },
    };

    let stdout = stdout_thread.join().unwrap_or_default();
    let stderr = stderr_thread.join().unwrap_or_default();

    Ok(Output {
        status,
        stdout,
        stderr,
    })
}

/// Terminates a child process and, on Windows, its entire descendant process tree so
/// workspace file locks are released before temporary directory cleanup.
pub(crate) fn kill_child_tree(child: &mut Child) {
    #[cfg(windows)]
    {
        let pid = child.id();
        let _ = Command::new("taskkill")
            .args(["/F", "/T", "/PID", &pid.to_string()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    let _ = child.kill();
    let _ = child.wait();
}
