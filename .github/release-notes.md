**Stark Servers** — an easier server manager: one screen for all your servers, safe buttons, alerts and a full log. Self-hosted. By [StarkMK](https://starkmk.com).

Install on macOS or Linux:

```sh
curl -fsSL https://raw.githubusercontent.com/starkmechanicalkernel/stark-servers/main/install.sh | sh
```

The same program is both the manager (`stark-servers run`) and the agent on each server (`stark-servers agent`). See the README to get started.

**New in 1.1.0:** people can sign in with [Stark ID](https://github.com/starkmechanicalkernel/stark-id) or another OpenID Connect provider, and get their role from groups. It is off until you turn it on, and local accounts keep working.

**New in 1.1.1:** behind some web servers, someone could fake their address and get around the limit on wrong passwords. That is fixed, and there are new automatic tests for sign-in, roles, joining and commands. The licences of the libraries and the font are included.

Every download is listed with its SHA-256 checksum in `SHA256SUMS.txt`; the installer checks it for you.
