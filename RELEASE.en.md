# MTProxy 1.4.0

Version 1.4.0 makes the proxy less noticeable, easier to manage, and easier to move to a new server.

## Highlights

### Better at looking like a normal website

The installer now tries to use port `443` by default. This is the same port used by most HTTPS websites, so the proxy does not stand out as much.

### New cover website mode

The strongest new setup is:

```bash
sudo bash install_mtproxy.sh \
  --engine telemt \
  --mode own-domain \
  --domain example.com \
  --email admin@example.com
```

In this mode the server runs a real HTTPS website. A normal visitor sees the website, while people with the correct link can use the proxy.

You need:

- your own domain;
- the domain pointing to this server;
- port `443` available;
- port `80` reachable for certificate issuance.

### Backup links

New option:

```bash
--domain-pool example.com,example.net,example.org
```

Users can receive a main link and backup links. If one option stops working, they can switch without reinstalling the server.

### Installation health check

New command:

```bash
sudo mtproxy-doctor.sh
```

It shows what works, what is not ideal, and what should be fixed.

### Easier migration to a new server

New commands:

```bash
sudo mtproxy-export.sh
sudo mtproxy-import.sh backup.tar.gz
```

They help move users and settings when the old IP gets blocked.

> Important: the backup contains user secrets. Store it somewhere safe.

### Strict protection mode

If the server is being actively scanned:

```bash
sudo mtproxy-lockdown.sh on
```

Return to normal mode:

```bash
sudo mtproxy-lockdown.sh off
```

### Optional scanner blocking

New option:

```bash
--scanner-shield
```

It enables an automatically updated blocklist for known mass-scanning addresses.

### Link sharing limit

For the `telemt` engine:

```bash
--max-unique-ips 5
```

This helps limit cases where one link leaks and is used by too many different people.

## Quick installation

Standard mode:

```bash
git clone https://github.com/lingeniare/MTProxy.git
cd MTProxy
sudo bash install_mtproxy.sh
```

Recommended mode with your own domain:

```bash
sudo bash install_mtproxy.sh \
  --engine telemt \
  --mode own-domain \
  --domain example.com \
  --email admin@example.com
```

## Upgrade from an older version

```bash
cd MTProxy
git pull
sudo bash install_mtproxy.sh
```

Existing users, secrets, port and domain are preserved.

## Other improvements

- Added `mtproxy-doctor.sh`, `mtproxy-lockdown.sh`, `mtproxy-export.sh` and `mtproxy-import.sh`.
- Improved IPv6 handling.
- Firewall rules survive reboots more reliably.
- Added automated tests: 64 checks, including GitHub Actions.
- The official Telegram engine remains the default option.

## Important notes

- No proxy can guarantee permanent protection from blocking.
- The strongest setup in this release is your own domain plus a real cover website.
- Public proxy registration makes fast discovery more likely.
- Voice and video calls are still not supported by MTProxy.

## Release verification

Automated tests completed with:

```text
PASS=64 FAIL=0
```
