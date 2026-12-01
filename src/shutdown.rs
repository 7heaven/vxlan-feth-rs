use std::io;

use tokio::signal::unix::{Signal, SignalKind, signal};

pub struct ShutdownSignals {
    terminate: Signal,
    interrupt: Signal,
}

impl ShutdownSignals {
    pub fn new() -> io::Result<Self> {
        // Install handlers before unblocking: an inherited pending signal must
        // trigger graceful cleanup rather than the default process termination.
        let signals = Self {
            terminate: signal(SignalKind::terminate())?,
            interrupt: signal(SignalKind::interrupt())?,
        };
        unblock_shutdown_signals()?;
        Ok(signals)
    }

    pub async fn wait(&mut self) {
        tokio::select! {
            _ = self.terminate.recv() => {},
            _ = self.interrupt.recv() => {},
        }
    }
}

fn unblock_shutdown_signals() -> io::Result<()> {
    // macOS privileged launchers can pass a blocked signal mask through exec.
    // Tokio installs handlers but does not unblock inherited signals. Unblock
    // just our two process-directed shutdown signals on the registering thread;
    // other threads may keep their masks and unrelated signals are untouched.
    unsafe {
        let mut set = std::mem::zeroed::<libc::sigset_t>();
        if libc::sigemptyset(&raw mut set) != 0
            || libc::sigaddset(&raw mut set, libc::SIGTERM) != 0
            || libc::sigaddset(&raw mut set, libc::SIGINT) != 0
        {
            return Err(io::Error::last_os_error());
        }
        let error = libc::pthread_sigmask(libc::SIG_UNBLOCK, &raw const set, std::ptr::null_mut());
        if error != 0 {
            return Err(io::Error::from_raw_os_error(error));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::{os::unix::process::CommandExt, process::Stdio, time::Duration};

    use tokio::io::{AsyncBufReadExt, BufReader};

    use super::*;

    #[tokio::test]
    async fn handles_inherited_blocked_shutdown_signals() {
        for signal in [libc::SIGTERM, libc::SIGINT] {
            let mut command = tokio::process::Command::new(std::env::current_exe().unwrap());
            command
                .args([
                    "--exact",
                    "shutdown::tests::shutdown_child",
                    "--ignored",
                    "--nocapture",
                ])
                .env("VXLAN_SHUTDOWN_CHILD", "1")
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::inherit())
                .kill_on_drop(true);
            // Only the subprocess inherits this mask; the test runner and its
            // parallel tests must never have their signal delivery changed.
            unsafe {
                command.as_std_mut().pre_exec(|| {
                    let mut set = std::mem::zeroed::<libc::sigset_t>();
                    libc::sigemptyset(&raw mut set);
                    libc::sigaddset(&raw mut set, libc::SIGTERM);
                    libc::sigaddset(&raw mut set, libc::SIGINT);
                    let error = libc::pthread_sigmask(
                        libc::SIG_BLOCK,
                        &raw const set,
                        std::ptr::null_mut(),
                    );
                    if error == 0 {
                        Ok(())
                    } else {
                        Err(io::Error::from_raw_os_error(error))
                    }
                });
            }
            let mut child = command.spawn().unwrap();
            let mut output = BufReader::new(child.stdout.take().unwrap()).lines();
            tokio::time::timeout(Duration::from_secs(5), async {
                loop {
                    let line = output
                        .next_line()
                        .await
                        .unwrap()
                        .expect("child exited before ready");
                    if line.contains("SHUTDOWN_READY") {
                        break;
                    }
                }
            })
            .await
            .expect("child did not become ready");
            let pid = libc::pid_t::try_from(child.id().unwrap()).unwrap();
            assert_eq!(unsafe { libc::kill(pid, signal) }, 0);
            let status = tokio::time::timeout(Duration::from_secs(5), child.wait())
                .await
                .expect("blocked shutdown signal was not handled")
                .unwrap();
            assert!(
                status.success(),
                "child did not shut down gracefully: {status}"
            );
        }
    }

    #[tokio::test]
    #[ignore = "subprocess helper for the signal-mask regression test"]
    async fn shutdown_child() {
        if std::env::var("VXLAN_SHUTDOWN_CHILD").as_deref() != Ok("1") {
            return;
        }
        let mut signals = ShutdownSignals::new().unwrap();
        println!("SHUTDOWN_READY");
        signals.wait().await;
    }
}
