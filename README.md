# Stark Servers

**An easier server manager.** One calm screen for all your servers: live health, safe buttons for everyday jobs, alerts when something breaks, and a full log of who did what. No SSH keys to hand around and no open ports on your servers. You host it yourself.

By [Stark Mechanical Kernel (StarkMK)](https://starkmk.com). Free and open source under the Apache License 2.0.

## What you get

- **Every server at a glance:** online or offline, CPU, memory, disk and uptime, updated every few seconds.
- **Safe buttons:** update packages, free disk space, restart a service, reboot. Each asks you to confirm first and shows its output live.
- **Run a command** on a server from the browser, if that server allows it.
- **Alerts:** a server goes offline, a disk passes 90%, or a service fails or stops. They appear in the Alerts page and can be posted to Slack, Discord, Mattermost or another chat webhook, plus a message when each is resolved.
- **People and roles:** owners manage everything, admins run actions, viewers can only look.
- **A full log:** every sign-in, action, join and change, with who and when.

## How it works

One program, `stark-servers`, plays two parts:

- The **manager** runs on one machine and serves the web page.
- An **agent** runs on each server and connects *out* to the manager over a WebSocket. Your servers need no open ports and no SSH keys, and they work behind home routers and firewalls.

A server joins with a **one-time join code** made on the manager's *Add server* page. The agent then gets its own secret and reconnects by itself if the connection drops.

## Quick start

**1. Install** (on the manager machine and on each server):

```sh
curl -fsSL https://raw.githubusercontent.com/starkmechanicalkernel/stark-servers/main/install.sh | sh
```

**2. Start the manager** on the machine that will host the web page:

```sh
stark-servers init --owner ada            # choose your password
stark-servers run --https                 # listens on 127.0.0.1:8770
```

Put HTTPS in front of it, for example with [Caddy](https://caddyserver.com):

```caddy
servers.example.com {
    reverse_proxy 127.0.0.1:8770
}
```

**3. Add a server.** Sign in at `https://servers.example.com`, open *Add a server*, make a join code, and run the command it shows on the server, as root:

```sh
sudo stark-servers agent --manager wss://servers.example.com/agent --join ABCD-EFGH-JKLM --name "Web server"
```

Add `--allow-commands` to let admins run their own commands on that server, and `--watch nginx` to be told if a service stops.

**4. Keep the agent running** with systemd:

```sh
stark-servers agent-service | sudo tee /etc/systemd/system/stark-servers-agent.service
sudo systemctl daemon-reload && sudo systemctl enable --now stark-servers-agent
```

## Sign in with Stark ID

Connect to [Stark ID](https://github.com/starkmechanicalkernel/stark-id) (or another OpenID Connect provider) so people use one account for all your apps:

```
stark-servers stark-id --issuer https://id.example.com --client-id servers --public-url https://servers.example.com
```

The client secret is read from `STARK_ID_SECRET` or asked for. The command prints the addresses to register in Stark ID. Roles come from groups: `servers-owner`, `servers-admin` and `servers-viewer` (change them with `--owner-group`, `--admin-group` and `--viewer-group`). People in none of these groups are refused. The sign-in page gets a **Sign in with Stark ID** button, and local password accounts keep working. When someone signs out of Stark ID or is switched off there, they are signed out here too.

Turn it off with `stark-servers stark-id --off`.

## Commands

| Command | What it does |
|---|---|
| `stark-servers init --owner NAME` | Creates the manager's data and the owner account. `--data` sets the folder. |
| `stark-servers run` | Runs the manager. `--bind` (default `127.0.0.1:8770`), `--https` when it's behind HTTPS, `--data`. |
| `stark-servers agent` | Runs the agent. First time: `--manager URL --join CODE`; options `--name`, `--allow-commands`, `--no-commands`, `--watch SERVICE`, `--config`. |
| `stark-servers agent-service` | Prints a systemd unit for the agent. |
| `stark-servers stark-id` | Turns on **Sign in with Stark ID**: `--issuer`, `--client-id`, `--public-url`, group options; `--off` to turn it off. |
| `stark-servers reset-password --user NAME` | Sets a new password if someone is locked out. |

## Security

- **Passwords** are hashed with Argon2. Sign-in sessions use an HttpOnly, SameSite=Strict cookie, and sign-in is locked for 15 minutes after 10 failed tries.
- **Changes need the page itself:** every change requires a header that other websites can't send, which blocks cross-site request forgery.
- **Strict content security policy** on the web page, with no outside scripts or styles.
- **Agents** join with a one-time code that expires after 24 hours. Each then has its own secret, stored only as a hash on the manager. Removing a server disconnects its agent for good.
- **Commands are off by default.** A server only runs free-form commands if its agent was started with `--allow-commands`, so even a compromised manager can only use the fixed buttons on other servers.
- **Everything is logged** in the audit log.
- Run the manager behind HTTPS (`--https`) before using it over the internet.

## Platforms

- **Agent:** Linux (full support, including systemd services and apt/dnf/yum/apk updates) and macOS (health, commands, and listing software updates).
- **Manager:** Linux and macOS.

## Credit

If you use or share Stark Servers, keep the NOTICE file. If it's part of your product, we'd love a mention:

> Server management by **Stark Servers** from StarkMK — https://starkmk.com

## License

Copyright 2026 Stark Mechanical Kernel (StarkMK). Licensed under the [Apache License, Version 2.0](LICENSE).
