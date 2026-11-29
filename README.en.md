<p align="center">
  <a href="README.md">Русский</a> &nbsp;|&nbsp; <b>English</b>
</p>

<p align="center">
  <img src="cover.webp" alt="MTProxy for Telegram" width="100%" />
</p>

<h1 align="center">MTProxy for Ubuntu</h1>

<p align="center">
  Simple one-command Telegram proxy setup for <b>Ubuntu 22.04 / 24.04</b><br/>
  with users, autostart, backup links and a real cover website
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg?style=flat-square" alt="License: MIT"/></a>
  <a href="https://ubuntu.com/"><img src="https://img.shields.io/badge/Platform-Ubuntu%2022.04%20%2F%2024.04-E95420.svg?style=flat-square&logo=ubuntu&logoColor=white" alt="Platform"/></a>
  <a href="CHANGELOG.md"><img src="https://img.shields.io/badge/Version-1.4.0-success.svg?style=flat-square" alt="Version"/></a>
  <a href="RELEASE.en.md"><img src="https://img.shields.io/badge/Release%20notes-1.4.0-7A5CFA.svg?style=flat-square" alt="Release notes"/></a>
</p>

<p align="center"><b>Project Sponsors</b></p>

<table>
<tr>
<td align="center" valign="top" width="50%">

<h3>💬 VEGA Chat</h3>

The most versatile AI chat in the world<br/>with free <b>Autopilot</b> — all AI models,<br/>image / video / music & website generation. Personalized for you.

<br/><br/>
<a href="https://vega.chat"><img src="https://img.shields.io/badge/Explore_VEGA-7A5CFA?style=for-the-badge&logo=sparkles&logoColor=white" alt="Explore VEGA"/></a>

</td>
<td align="center" valign="top" width="50%">

<h3>🔌 VEGA API</h3>

All <b>OpenRouter</b> endpoints in Russia + catalog of<br/><b>MCP, SKILL, apps</b> and <b>VEGA SKILL API</b><br/>to build your own AI apps without limits.

<br/><br/>
<a href="https://api.vega.chat"><img src="https://img.shields.io/badge/Explore_API-00B37E?style=for-the-badge&logo=rocket&logoColor=white" alt="Explore API"/></a>

</td>
</tr>
</table>

---

## What this project does

- **Installs a Telegram proxy with one command.** You get a connection link and QR code at the end.
- **Supports separate users.** Every user has their own link and can be removed independently.
- **Tries to look like a normal HTTPS website.** Port `443` is used by default when available.
- **Can use your own domain.** The installer can create a real cover website on the same server.
- **Creates backup links.** If one domain stops working, users can switch to another one.
- **Restarts itself after failures.** A watchdog keeps the proxy running.
- **Makes server migration easier.** Backup and restore commands are included.
- **Checks the installation for you.** One command shows what works and what needs attention.

---

## Quick start

```bash
git clone https://github.com/lingeniare/MTProxy.git
cd MTProxy
sudo bash install_mtproxy.sh
```

When installation finishes, the script prints:

- your connection link;
- a QR code;
- user management commands;
- the result of the automatic health check.

---

## Choose an installation mode

### 1. Simple automatic setup

Use this if you just want a working proxy:

```bash
sudo bash install_mtproxy.sh
```

The installer chooses a free port, a working domain and configures automatic startup.

### 2. Best mode — your own domain and cover website

This is the recommended mode if you own a domain:

```bash
sudo bash install_mtproxy.sh \
  --engine telemt \
  --mode own-domain \
  --domain example.com \
  --email admin@example.com
```

In this mode the server runs a real HTTPS website. A normal visitor sees the website, while people with the correct link can use the proxy.

Before installing, make sure:

- you own `example.com`;
- the domain points to this server;
- port `443` is free;
- port `80` is reachable so the certificate can be issued.

### 3. Setup with backup links

```bash
sudo bash install_mtproxy.sh \
  --domain-pool example.com,example.net,example.org
```

The first domain becomes the main one. The others are used for backup links.

### 4. Extra protection against mass scanners

```bash
sudo bash install_mtproxy.sh --scanner-shield
```

This optional feature blocks part of the mass-scanning traffic. It does not replace a good domain and a real cover website.

---

## User management

```bash
sudo mtproxy-user.sh add alice     # create a user
sudo mtproxy-user.sh link alice    # show the link again
sudo mtproxy-user.sh list          # list users
sudo mtproxy-user.sh del alice     # remove access
```

Each user gets a separate link. Removing one user does not affect the others.

---

## Useful commands

```bash
sudo mtproxy-doctor.sh              # check the installation
sudo mtproxy-lockdown.sh on         # temporarily enable strict mode
sudo mtproxy-lockdown.sh off        # return to normal mode
sudo mtproxy-export.sh              # create a backup
sudo systemctl status MTProxy       # service status
sudo systemctl restart MTProxy      # restart
sudo journalctl -u MTProxy -f       # live logs
```

### What `mtproxy-doctor.sh` checks

The command checks simple practical things:

- whether the proxy is running;
- whether the port is open;
- whether the cover website is visible;
- whether the domain is configured correctly;
- whether the diagnostic page is exposed;
- whether public mode is enabled.

Problems are shown as `WARN` or `FAIL`.

---

## Moving to a new server

If the old IP gets blocked, you do not need to recreate users manually.

On the old server:

```bash
sudo mtproxy-export.sh
```

Copy the archive to the new server, install the proxy, then run:

```bash
sudo mtproxy-import.sh backup.tar.gz
```

> The backup contains user secrets. Do not share it publicly and store it somewhere safe.

---

## Main installation options

Most users do not need any extra options.

| Option | What it does |
|--------|--------------|
| `--engine telemt` | Enables the newer masking engine |
| `--mode own-domain` | Creates a real cover website on your domain |
| `--domain example.com` | Uses the specified domain |
| `--domain-pool a.com,b.com` | Creates main and backup links |
| `--email you@example.com` | Email for the cover website certificate |
| `--port auto` | Tries port `443` first; this is the default |
| `--port random` | Uses a random high port |
| `--scanner-shield` | Blocks part of mass-scanning traffic |
| `--max-unique-ips N` | Limits how many different addresses one user can use in `telemt` mode |
| `--rate-profile normal` | Normal connection limits; this is the default |
| `--rate-profile strict` | Stricter connection limits |
| `--rate-profile off` | Disables these limits |
| `--ipv6` | Enables IPv6 when available |
| `--tune-net` | Applies additional network tuning |
| `--tag`, `-P` | Tag for a public proxy; not recommended for private use |

---

## How it works in simple terms

A basic proxy can stand out because the server looks empty or unusual.

This project tries to make the server look like a normal website:

1. it prefers port `443`, like most websites;
2. it can use your real domain;
3. it can show a real website to random visitors;
4. only people with the correct link get proxy access;
5. it gives you backup links and migration tools.

This cannot make blocking impossible, but it makes quick detection much less likely.

---

## Updating

```bash
cd MTProxy
git pull
sudo bash install_mtproxy.sh
```

Re-running the installer keeps users, secrets, port and domain. Existing links continue to work.

---

## Uninstall

```bash
sudo bash uninstall_mtproxy.sh
```

This removes the proxy, service users, firewall rules, update jobs and the created cover website.

The `nginx` and `certbot` packages are not removed automatically because other websites on the server may use them.

---

## Limitations

- MTProxy works for Telegram messages and media.
- Voice and video calls are not supported.
- No proxy can guarantee permanent protection from blocking.
- Do not publish your link openly: smaller private proxies usually live longer.

---

## Ubuntu 24.04 compatibility note

On some new systems, the original Telegram engine has a problem with large process IDs. The installer detects this and applies the workaround automatically.

Manual configuration is normally not required.

---

## Tests

The project includes automated tests for the main user scenarios:

```bash
bash tests/run_tests.sh
```

The same tests run automatically in GitHub Actions.

---

## Requirements

- Ubuntu 22.04 LTS or 24.04 LTS
- root access
- internet access
- your own domain for `own-domain` mode

---

<p align="center">
  <b>☕ Support the project</b><br/>
  <a href="https://buymeacoffee.com/vegaspace" target="_blank"><img src="https://cdn.buymeacoffee.com/buttons/v2/default-yellow.png" alt="Buy Me A Coffee" height="50" width="210"/></a>
</p>

<p align="center">
  <a href="CHANGELOG.md">Changelog</a> •
  <a href="RELEASE.en.md">Release notes</a> •
  <a href="CONTRIBUTING.md">Contributing</a> •
  <a href="SECURITY.md">Security</a> •
  <a href="LICENSE">MIT License</a>
</p>

<p align="center">
  <sub>© 2026 <a href="https://getmyai.io">AI for people and business</a></sub>
</p>
