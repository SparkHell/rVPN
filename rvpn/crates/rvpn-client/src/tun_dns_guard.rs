#[cfg(target_os = "macos")]
use crate::macos_dns::SystemDns;
#[cfg(windows)]
use crate::windows_dns::SystemDns;
use anyhow::{Context, Result};

// A separate process holds the existing DNS restoration guard. The OS closes
// the anonymous pipe if the VPN process is terminated without running Drop.
pub(crate) struct TunDnsGuard(std::process::Child);

impl TunDnsGuard {
    pub(crate) fn start() -> Result<Self> {
        use std::{
            io::{BufRead, Write},
            process::{Command, Stdio},
        };
        let mut command = Command::new(std::env::current_exe()?);
        #[cfg(windows)]
        std::os::windows::process::CommandExt::creation_flags(&mut command, 0x08000000);
        #[cfg(target_os = "macos")]
        std::os::unix::process::CommandExt::process_group(&mut command, 0);
        let mut guard = Self(
            command
                .arg("--tun-dns-guard")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .context("Start TUN DNS recovery process")?,
        );
        guard
            .0
            .stdin
            .as_mut()
            .context("Missing DNS control pipe")?
            .write_all(b"rvpn-tun\n")?;
        let pipe = guard
            .0
            .stdout
            .take()
            .context("Missing DNS readiness pipe")?;
        let mut line = String::new();
        std::io::BufReader::new(pipe).read_line(&mut line)?;
        let problem: Option<String> =
            serde_json::from_str(&line).context("TUN DNS helper stopped before startup")?;
        if let Some(problem) = problem {
            anyhow::bail!("{problem}");
        }
        Ok(guard)
    }
}

impl Drop for TunDnsGuard {
    fn drop(&mut self) {
        drop(self.0.stdin.take());
        if let Err(error) = self.0.wait() {
            tracing::warn!(%error, "Waiting for system DNS restoration failed");
        }
    }
}

#[doc(hidden)]
pub fn run_tun_dns_guard() -> Result<()> {
    use std::io::{Read, Write};
    let mut request = [0; 9];
    std::io::stdin().read_exact(&mut request)?;
    anyhow::ensure!(&request == b"rvpn-tun\n", "Invalid TUN DNS helper request");
    let guard = SystemDns::take_over();
    let problem = guard.as_ref().err().map(|error| format!("{error:#}"));
    writeln!(std::io::stdout(), "{}", serde_json::to_string(&problem)?)?;
    std::io::stdout().flush()?;
    let _guard = guard?;
    std::io::copy(&mut std::io::stdin(), &mut std::io::sink())?;
    Ok(())
}
