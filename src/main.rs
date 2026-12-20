// Stark Servers — an easier server manager.
// Copyright 2026 Stark Mechanical Kernel (StarkMK) — https://starkmk.com
// Licensed under the Apache License 2.0. See LICENSE and NOTICE.

mod agent;
mod manager;
mod proto;

use anyhow::{bail, Result};
use clap::{Parser, Subcommand};
use std::{net::SocketAddr, path::PathBuf};

#[derive(Parser)]
#[command(name = "stark-servers", version, about = "An easier server manager: one screen for all your servers.\nBy Stark Mechanical Kernel (StarkMK) — https://starkmk.com")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Set up the manager and create the owner account (once).
    Init {
        /// Your user name.
        #[arg(long)]
        owner: String,
        /// Where the manager keeps its data.
        #[arg(long, env = "STARK_SERVERS_DATA", default_value = "stark-servers-data")]
        data: PathBuf,
    },
    /// Run the manager (the web page and the place agents connect to).
    Run {
        #[arg(long, env = "STARK_SERVERS_DATA", default_value = "stark-servers-data")]
        data: PathBuf,
        /// Address to listen on. Keep 127.0.0.1 and put HTTPS (e.g. Caddy) in front.
        #[arg(long, default_value = "127.0.0.1:8770")]
        bind: SocketAddr,
        /// Mark the sign-in cookie as HTTPS-only. Use this when the manager is behind HTTPS.
        #[arg(long)]
        https: bool,
    },
    /// Run the agent on a server, so it shows up in the manager.
    Agent {
        /// The manager's agent address, e.g. wss://servers.example.com/agent (only needed the first time).
        #[arg(long)]
        manager: Option<String>,
        /// The one-time join code from the manager's "Add server" page (only the first time).
        #[arg(long)]
        join: Option<String>,
        /// The name to show in the manager.
        #[arg(long)]
        name: Option<String>,
        /// Allow admins to run their own commands on this server from the manager.
        #[arg(long)]
        allow_commands: bool,
        /// Turn running commands off again.
        #[arg(long, conflicts_with = "allow_commands")]
        no_commands: bool,
        /// Services to watch, e.g. --watch nginx --watch postgresql
        #[arg(long)]
        watch: Vec<String>,
        /// Where the agent keeps its settings.
        #[arg(long)]
        config: Option<PathBuf>,
    },
    /// Print a systemd unit that keeps the agent running (Linux).
    AgentService {
        /// Where the stark-servers program is installed.
        #[arg(long, default_value = "/usr/local/bin/stark-servers")]
        bin: String,
    },
    /// Set a new password for an account (if someone is locked out).
    ResetPassword {
        #[arg(long)]
        user: String,
        #[arg(long, env = "STARK_SERVERS_DATA", default_value = "stark-servers-data")]
        data: PathBuf,
    },
}

fn ask_password() -> Result<String> {
    if let Ok(p) = std::env::var("STARK_SERVERS_PASSWORD") { return Ok(p); }
    let p = rpassword::prompt_password("New password (at least 10 characters): ")?;
    if rpassword::prompt_password("Type it again: ")? != p { bail!("the passwords don't match"); }
    Ok(p)
}

#[tokio::main]
async fn main() {
    if let Err(e) = run().await { eprintln!("stark-servers: {e:#}"); std::process::exit(2); }
}

async fn run() -> Result<()> {
    match Cli::parse().cmd {
        Cmd::Init { owner, data } => {
            let db = manager::open_db(&data)?;
            let n: i64 = db.query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0))?;
            if n > 0 { bail!("this manager already has accounts — use reset-password if you're locked out"); }
            manager::create_user(&db, &owner, &ask_password()?, "owner")?;
            println!("Stark Servers is ready. Start it with:\n  stark-servers run --data {}", data.display());
        }
        Cmd::Run { data, bind, https } => manager::serve(&data, bind, https).await?,
        Cmd::Agent { manager, join, name, allow_commands, no_commands, watch, config } => {
            let allow = if allow_commands { Some(true) } else if no_commands { Some(false) } else { None };
            agent::run(agent::AgentArgs {
                config: config.unwrap_or_else(agent::default_config_path), manager, join, name, allow_commands: allow, watch,
            }).await?
        }
        Cmd::AgentService { bin } => {
            println!("# Save as /etc/systemd/system/stark-servers-agent.service, then:\n#   systemctl daemon-reload && systemctl enable --now stark-servers-agent\n\
[Unit]\nDescription=Stark Servers agent\nAfter=network-online.target\nWants=network-online.target\n\n\
[Service]\nExecStart={bin} agent --config /etc/stark-servers/agent.json\nRestart=always\nRestartSec=5\nUser=root\n\n\
[Install]\nWantedBy=multi-user.target");
        }
        Cmd::ResetPassword { user, data } => {
            let db = manager::open_db(&data)?;
            let p = ask_password()?;
            if p.chars().count() < 10 { bail!("passwords need at least 10 characters"); }
            let n = db.execute("UPDATE users SET pass=?1 WHERE name=?2", rusqlite::params![manager::hash_password(&p)?, user])?;
            if n == 0 { bail!("no user called {user}"); }
            db.execute("DELETE FROM sessions WHERE user_id=(SELECT id FROM users WHERE name=?1)", rusqlite::params![user])?;
            println!("New password set for {user}.");
        }
    }
    Ok(())
}
