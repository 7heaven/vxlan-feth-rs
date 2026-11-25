use crate::config::HealthConfig;
use std::{io, process::Stdio, time::Duration};

/// No probe is enabled implicitly. Targets must be reachable through the feth.
pub async fn monitor(config: Option<&HealthConfig>, interface: &str) -> io::Result<()> {
    let Some(config) = config else {
        return std::future::pending().await;
    };
    monitor_with_probe(config, || probe(config, interface)).await
}

async fn probe(config: &HealthConfig, interface: &str) -> io::Result<bool> {
    let target = config.target.to_string();
    let mut command = tokio::process::Command::new(if config.target.is_ipv4() {
        "/sbin/ping"
    } else {
        "/sbin/ping6"
    });
    command.args(["-n", "-q", "-c", "1"]);
    command.args([
        if config.target.is_ipv4() { "-b" } else { "-I" },
        interface,
        &target,
    ]);
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()?;
    let success = if let Ok(status) =
        tokio::time::timeout(Duration::from_secs(config.timeout_secs), child.wait()).await
    {
        status?.success()
    } else {
        child.kill().await?;
        let _ = child.wait().await;
        false
    };
    Ok(success)
}

async fn monitor_with_probe<F, P>(config: &HealthConfig, mut probe: F) -> io::Result<()>
where
    F: FnMut() -> P,
    P: std::future::Future<Output = io::Result<bool>>,
{
    tokio::time::sleep(Duration::from_secs(config.startup_grace_secs)).await;
    let mut misses = 0;
    loop {
        let target = config.target;
        let success = probe().await?;
        misses = if success { 0 } else { misses + 1 };
        if misses > 0 {
            tracing::warn!(%target, misses, threshold = config.failures, "overlay health probe failed");
        }
        if misses >= config.failures {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!(
                    "overlay target {target} failed {misses} probes; requesting supervised restart"
                ),
            ));
        }
        tokio::time::sleep(Duration::from_secs(config.interval_secs)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn grace_period_and_success_reset_prevent_premature_restart() {
        let config = HealthConfig {
            target: "10.0.0.1".parse().unwrap(),
            interval_secs: 10,
            timeout_secs: 2,
            failures: 3,
            startup_grace_secs: 30,
        };
        let mut responses = [false, false, true, false, false, false].into_iter();
        let started = tokio::time::Instant::now();
        let error = monitor_with_probe(&config, || {
            std::future::ready(Ok(responses.next().unwrap()))
        })
        .await
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert_eq!(started.elapsed(), Duration::from_secs(80));
    }

    #[tokio::test(start_paused = true)]
    async fn disabled_probe_never_requests_restart() {
        assert!(
            tokio::time::timeout(Duration::from_secs(3600), monitor(None, "unused"))
                .await
                .is_err()
        );
    }
}
