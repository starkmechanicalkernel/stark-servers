// Stark Servers — the agent that runs on each server.
// It connects *out* to the manager (no open ports, no SSH keys), reports health every few
// seconds, and runs the actions the manager asks for.
// Copyright 2026 Stark Mechanical Kernel (StarkMK). Licensed under the Apache License 2.0.

use crate::proto::{valid_service_name, Action, Disk, FromAgent, HostInfo, Metrics, ToAgent};
use anyhow::{bail, Context, Result};
use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use std::{path::PathBuf, process::Stdio, time::Duration};
use sysinfo::{Disks, System};
use tokio::{io::{AsyncBufReadExt, BufReader}, process::Command, sync::mpsc};
use tokio_tungstenite::tungstenite::Message;

const MAX_OUTPUT: usize = 1024 * 1024;
const JOB_TIMEOUT: Duration = Duration::from_secs(20 * 60);

#[derive(Serialize, Deserialize, Default, Clone)]
pub struct AgentConfig {
    pub manager: String,
    pub server_id: Option<i64>,
    pub secret: Option<String>,
    pub allow_commands: bool,
    #[serde(default)]
    pub watch: Vec<String>,
}

pub fn default_config_path() -> PathBuf {
    if is_root() { return PathBuf::from("/etc/stark-servers/agent.json"); }
    dirs_config().join("stark-servers").join("agent.json")
}

/// Running as root? On Linux the owner of /proc/self is the process's user; elsewhere fall back to $USER.
fn is_root() -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let Ok(m) = std::fs::metadata("/proc/self") { return m.uid() == 0; }
        return std::env::var("USER").map(|u| u == "root").unwrap_or(false);
    }
    #[allow(unreachable_code)]
    false
}

fn dirs_config() -> PathBuf {
    if let Ok(x) = std::env::var("XDG_CONFIG_HOME") { return PathBuf::from(x); }
    let home = std::env::var("HOME").or_else(|_| std::env::var("USERPROFILE")).unwrap_or_else(|_| ".".into());
    if cfg!(target_os = "macos") { PathBuf::from(home).join("Library/Application Support") } else { PathBuf::from(home).join(".config") }
}

fn save_config(path: &PathBuf, c: &AgentConfig) -> Result<()> {
    if let Some(d) = path.parent() { std::fs::create_dir_all(d)?; }
    let data = serde_json::to_vec_pretty(c)?;
    #[cfg(unix)]
    {
        use std::{io::Write, os::unix::fs::OpenOptionsExt};
        let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(path)?;
        f.write_all(&data)?;
    }
    #[cfg(not(unix))]
    std::fs::write(path, data)?;
    Ok(())
}

pub struct AgentArgs {
    pub config: PathBuf,
    pub manager: Option<String>,
    pub join: Option<String>,
    pub name: Option<String>,
    pub allow_commands: Option<bool>,
    pub watch: Vec<String>,
}

pub async fn run(a: AgentArgs) -> Result<()> {
    let mut cfg: AgentConfig = std::fs::read(&a.config).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
    if let Some(m) = a.manager { cfg.manager = m; }
    if let Some(ac) = a.allow_commands { cfg.allow_commands = ac; }
    if !a.watch.is_empty() { cfg.watch = a.watch; }
    cfg.watch.retain(|s| valid_service_name(s));
    if cfg.manager.is_empty() { bail!("no manager address — use --manager wss://your-manager/agent"); }
    if cfg.secret.is_none() && a.join.is_none() { bail!("this server hasn't joined yet — use --join CODE from the manager's 'Add server' page"); }
    let mut join = a.join;
    let mut backoff = 2u64;
    loop {
        match session(&a.config, &mut cfg, join.as_deref(), a.name.as_deref()).await {
            Ok(Stop::Joined) => { join = None; backoff = 2; continue; }
            Ok(Stop::Removed(why)) => { eprintln!("stark-servers agent: the manager closed this server: {why}"); return Ok(()); }
            Ok(Stop::Lost) => { backoff = 2; eprintln!("stark-servers agent: connection lost, reconnecting"); }
            Err(e) => {
                eprintln!("stark-servers agent: {e:#}");
                if join.is_some() && e.to_string().contains("join") { return Err(e); }
            }
        }
        tokio::time::sleep(Duration::from_secs(backoff)).await;
        backoff = (backoff * 2).min(60);
    }
}

enum Stop { Joined, Removed(String), Lost }

async fn session(cfg_path: &PathBuf, cfg: &mut AgentConfig, join: Option<&str>, name: Option<&str>) -> Result<Stop> {
    let (ws, _) = tokio_tungstenite::connect_async(cfg.manager.as_str()).await.with_context(|| format!("connecting to {}", cfg.manager))?;
    let (mut sink, mut stream) = ws.split();
    let info = host_info();
    let hello = FromAgent::Hello {
        join: if cfg.secret.is_none() { join.map(str::to_string) } else { None },
        server_id: cfg.server_id, secret: cfg.secret.clone(),
        name: name.map(str::to_string), info, allow_commands: cfg.allow_commands,
        version: env!("CARGO_PKG_VERSION").into(),
    };
    sink.send(Message::Text(serde_json::to_string(&hello)?.into())).await?;

    // First reply: welcome (joined), ready (known server) or bye.
    let first = tokio::time::timeout(Duration::from_secs(15), stream.next()).await.context("the manager didn't answer")?;
    let first: ToAgent = match first { Some(Ok(Message::Text(t))) => serde_json::from_str(&t)?, _ => bail!("the manager closed the connection") };
    match first {
        ToAgent::Welcome { server_id, secret } => {
            cfg.server_id = Some(server_id);
            cfg.secret = Some(secret);
            save_config(cfg_path, cfg)?;
            eprintln!("stark-servers agent: joined as server #{server_id}; settings saved to {}", cfg_path.display());
            return Ok(Stop::Joined);
        }
        ToAgent::Ready { server_id } => eprintln!("stark-servers agent: connected as server #{server_id}"),
        ToAgent::Bye { reason } => {
            if join.is_some() && cfg.secret.is_none() { bail!("join refused: {reason}"); }
            return Ok(Stop::Removed(reason));
        }
        ToAgent::Run { .. } => bail!("unexpected first message"),
    }

    let (tx, mut rx) = mpsc::channel::<FromAgent>(256);
    let writer = tokio::spawn(async move {
        while let Some(m) = rx.recv().await {
            let Ok(s) = serde_json::to_string(&m) else { continue };
            if sink.send(Message::Text(s.into())).await.is_err() { break; }
        }
    });
    let mtx = tx.clone();
    let watch = cfg.watch.clone();
    let metrics = tokio::spawn(async move {
        let mut sys = System::new();
        loop {
            let m = tokio::task::block_in_place(|| collect(&mut sys, &watch));
            if mtx.send(FromAgent::Metrics(m)).await.is_err() { break; }
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    });

    let allow = cfg.allow_commands;
    let result = loop {
        let Some(msg) = stream.next().await else { break Stop::Lost };
        let text = match msg { Ok(Message::Text(t)) => t, Ok(Message::Close(_)) | Err(_) => break Stop::Lost, _ => continue };
        match serde_json::from_str::<ToAgent>(&text) {
            Ok(ToAgent::Run { job, action }) => { let tx = tx.clone(); tokio::spawn(async move { run_job(job, action, allow, tx).await }); }
            Ok(ToAgent::Bye { reason }) => break Stop::Removed(reason),
            _ => {}
        }
    };
    metrics.abort();
    drop(tx);
    let _ = writer.await;
    Ok(result)
}

fn host_info() -> HostInfo {
    HostInfo {
        hostname: System::host_name().unwrap_or_default(),
        os: System::long_os_version().unwrap_or_else(|| std::env::consts::OS.into()),
        kernel: System::kernel_version().unwrap_or_default(),
        arch: System::cpu_arch(),
        cpus: std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1),
    }
}

fn has_systemd() -> bool { std::path::Path::new("/run/systemd/system").exists() }
fn has(cmd: &str) -> bool { std::env::var_os("PATH").map(|p| std::env::split_paths(&p).any(|d| d.join(cmd).is_file())).unwrap_or(false) }

fn collect(sys: &mut System, watch: &[String]) -> Metrics {
    sys.refresh_cpu_usage();
    std::thread::sleep(sysinfo::MINIMUM_CPU_UPDATE_INTERVAL.max(Duration::from_millis(250)));
    sys.refresh_cpu_usage();
    sys.refresh_memory();
    let la = System::load_average();
    let mut disks: Vec<Disk> = vec![];
    for d in Disks::new_with_refreshed_list().list() {
        let mount = d.mount_point().to_string_lossy().into_owned();
        let total = d.total_space();
        if total < 1 << 30 { continue; }
        if mount.starts_with("/System/Volumes/") && mount != "/System/Volumes/Data" { continue; }
        if mount.starts_with("/snap/") || mount.starts_with("/boot/efi") || mount.starts_with("/run") { continue; }
        if disks.iter().any(|x| x.mount == mount) || !std::path::Path::new(&mount).is_dir() { continue; } // skip single files mounted into containers
        disks.push(Disk { mount, used: total.saturating_sub(d.available_space()), total });
    }
    let supported = has_systemd();
    let mut failed = vec![];
    let mut watched = vec![];
    if supported {
        if let Ok(o) = std::process::Command::new("systemctl").args(["list-units", "--type=service", "--state=failed", "--no-legend", "--plain"]).output() {
            failed = String::from_utf8_lossy(&o.stdout).lines().filter_map(|l| l.split_whitespace().next()).map(str::to_string).collect();
        }
        for s in watch {
            let st = std::process::Command::new("systemctl").args(["is-active", s]).output()
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).unwrap_or_else(|_| "unknown".into());
            watched.push((s.clone(), st));
        }
    }
    Metrics {
        cpu: sys.global_cpu_usage(),
        mem_used: sys.used_memory(), mem_total: sys.total_memory(),
        swap_used: sys.used_swap(), swap_total: sys.total_swap(),
        load: [la.one, la.five, la.fifteen], uptime: System::uptime(),
        disks, failed_services: failed, watched, services_supported: supported,
    }
}

/// The shell script for an action, or a reason it can't run here.
fn script_for(action: &Action, allow_commands: bool) -> Result<String, String> {
    Ok(match action {
        Action::RestartService { name } => {
            if !valid_service_name(name) { return Err("that is not a valid service name".into()); }
            if !has_systemd() { return Err("this system has no systemd, so services can't be restarted from here".into()); }
            format!("systemctl restart {name} && systemctl is-active {name}")
        }
        Action::UpdatePackages => {
            if has("apt-get") { "apt-get update && DEBIAN_FRONTEND=noninteractive apt-get -y -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold upgrade".into() }
            else if has("dnf") { "dnf -y upgrade".into() }
            else if has("yum") { "yum -y update".into() }
            else if has("apk") { "apk update && apk upgrade".into() }
            else if cfg!(target_os = "macos") { "softwareupdate --list".into() }
            else { return Err("no supported package manager found (apt, dnf, yum or apk)".into()); }
        }
        Action::Cleanup => {
            let mut s = String::from("echo 'Before:'; df -h /\n");
            if has("apt-get") { s.push_str("apt-get -y autoremove && apt-get clean\n"); }
            if has("dnf") { s.push_str("dnf -y autoremove; dnf clean all\n"); }
            if has("journalctl") { s.push_str("journalctl --vacuum-time=14d\n"); }
            if has("docker") { s.push_str("docker image prune -f\n"); }
            s.push_str("echo 'After:'; df -h /");
            s
        }
        Action::Reboot => {
            if cfg!(target_os = "macos") { "sleep 3; shutdown -r now".into() } else { "sleep 3; (systemctl reboot || shutdown -r now)".into() }
        }
        Action::Command { line } => {
            if !allow_commands { return Err("commands are turned off on this server (start the agent with --allow-commands to allow them)".into()); }
            line.clone()
        }
    })
}

async fn run_job(job: i64, action: Action, allow_commands: bool, tx: mpsc::Sender<FromAgent>) {
    let script = match script_for(&action, allow_commands) {
        Ok(s) => s,
        Err(why) => { let _ = tx.send(FromAgent::Done { job, ok: false, exit: None, note: Some(why) }).await; return; }
    };
    if matches!(action, Action::Reboot) {
        let _ = tx.send(FromAgent::Output { job, chunk: "Rebooting in 3 seconds…\n".into() }).await;
        let _ = tx.send(FromAgent::Done { job, ok: true, exit: Some(0), note: Some("reboot started".into()) }).await;
        let _ = Command::new("sh").arg("-c").arg(&script).stdout(Stdio::null()).stderr(Stdio::null()).spawn();
        return;
    }
    let child = Command::new("sh").arg("-c").arg(&script).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).kill_on_drop(true).spawn();
    let mut child = match child {
        Ok(c) => c,
        Err(e) => { let _ = tx.send(FromAgent::Done { job, ok: false, exit: None, note: Some(format!("could not start: {e}")) }).await; return; }
    };
    let out = child.stdout.take().unwrap();
    let err = child.stderr.take().unwrap();
    let (ltx, mut lrx) = mpsc::channel::<String>(512);
    for r in [Box::new(out) as Box<dyn tokio::io::AsyncRead + Unpin + Send>, Box::new(err)] {
        let ltx = ltx.clone();
        tokio::spawn(async move {
            let mut lines = BufReader::new(r).lines();
            while let Ok(Some(l)) = lines.next_line().await { if ltx.send(l + "\n").await.is_err() { break; } }
        });
    }
    drop(ltx);
    let mut sent = 0usize;
    let mut capped = false;
    let forward = async {
        while let Some(l) = lrx.recv().await {
            if sent + l.len() > MAX_OUTPUT { capped = true; continue; }
            sent += l.len();
            let _ = tx.send(FromAgent::Output { job, chunk: l }).await;
        }
    };
    let finished = tokio::time::timeout(JOB_TIMEOUT, async { forward.await; child.wait().await }).await;
    let (ok, exit, mut note) = match finished {
        Ok(Ok(st)) => (st.success(), st.code(), None),
        Ok(Err(e)) => (false, None, Some(format!("{e}"))),
        Err(_) => (false, None, Some("stopped after 20 minutes".into())),
    };
    if capped { note = Some(note.map(|n| n + "; ").unwrap_or_default() + "output was cut off after 1 MB"); }
    let _ = tx.send(FromAgent::Done { job, ok, exit, note }).await;
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn commands_need_permission() {
        assert!(script_for(&Action::Command { line: "uptime".into() }, false).is_err());
        assert_eq!(script_for(&Action::Command { line: "uptime".into() }, true).unwrap(), "uptime");
        assert!(script_for(&Action::RestartService { name: "x; reboot".into() }, true).is_err());
    }
    #[test]
    fn metrics_collect() {
        let mut s = System::new();
        let m = collect(&mut s, &[]);
        assert!(m.mem_total > 0 && m.uptime > 0);
    }
}
