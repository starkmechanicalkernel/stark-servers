// Stark Servers — messages between an agent (on each server) and the manager.
// Copyright 2026 Stark Mechanical Kernel (StarkMK). Licensed under the Apache License 2.0.

use serde::{Deserialize, Serialize};

/// Agent → manager.
#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(tag = "t", rename_all = "kebab-case")]
pub enum FromAgent {
    /// First message on every connection. New agents send `join`; known agents send `server_id` + `secret`.
    Hello {
        join: Option<String>,
        server_id: Option<i64>,
        secret: Option<String>,
        name: Option<String>,
        info: HostInfo,
        allow_commands: bool,
        version: String,
    },
    Metrics(Metrics),
    Output { job: i64, chunk: String },
    Done { job: i64, ok: bool, exit: Option<i32>, note: Option<String> },
}

/// Manager → agent.
#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(tag = "t", rename_all = "kebab-case")]
pub enum ToAgent {
    /// Sent once, after a successful join: the agent saves these and uses them from now on.
    Welcome { server_id: i64, secret: String },
    Ready { server_id: i64 },
    Run { job: i64, action: Action },
    Bye { reason: String },
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum Action {
    RestartService { name: String },
    UpdatePackages,
    Cleanup,
    Reboot,
    Command { line: String },
}

impl Action {
    pub fn label(&self) -> String {
        match self {
            Action::RestartService { name } => format!("Restart service {name}"),
            Action::UpdatePackages => "Update packages".into(),
            Action::Cleanup => "Free disk space".into(),
            Action::Reboot => "Reboot".into(),
            Action::Command { line } => format!("Run: {line}"),
        }
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct HostInfo {
    pub hostname: String,
    pub os: String,
    pub kernel: String,
    pub arch: String,
    pub cpus: usize,
}

#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct Metrics {
    pub cpu: f32,
    pub mem_used: u64,
    pub mem_total: u64,
    pub swap_used: u64,
    pub swap_total: u64,
    pub load: [f64; 3],
    pub uptime: u64,
    pub disks: Vec<Disk>,
    /// Services that have failed (systemd) — empty where the system has no service manager we read.
    pub failed_services: Vec<String>,
    /// Services the agent was asked to watch, with their state ("active", "inactive", "failed", …).
    pub watched: Vec<(String, String)>,
    pub services_supported: bool,
}

#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct Disk {
    pub mount: String,
    pub used: u64,
    pub total: u64,
}

/// A service name we will pass to systemctl: letters, digits and @ . _ - only.
pub fn valid_service_name(s: &str) -> bool {
    !s.is_empty() && s.len() <= 128 && s.chars().all(|c| c.is_ascii_alphanumeric() || "@._-".contains(c)) && !s.starts_with('-')
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn service_names() {
        assert!(valid_service_name("nginx"));
        assert!(valid_service_name("getty@tty1.service"));
        assert!(!valid_service_name("nginx; rm -rf /"));
        assert!(!valid_service_name("--help"));
        assert!(!valid_service_name(""));
    }
    #[test]
    fn roundtrip() {
        let a = ToAgent::Run { job: 3, action: Action::RestartService { name: "caddy".into() } };
        let s = serde_json::to_string(&a).unwrap();
        assert!(s.contains("\"t\":\"run\"") && s.contains("\"kind\":\"restart-service\""));
        let back: ToAgent = serde_json::from_str(&s).unwrap();
        matches!(back, ToAgent::Run { job: 3, .. });
    }
}
