<p align="center">
  <img src="../assets/guide-self-hosting.png" alt="Self-Hosting Guide: Vector Relay Guide for Beginners" width="820">
</p>

# Self-Hosting Guide: Deploy a Relay with Docker

**Level:** Beginner &nbsp;·&nbsp; **Time:** about 45 minutes &nbsp;·&nbsp; **Coding:** none

By the end of this guide you'll have your own relay at an address like `wss://relay.example.com`, with its own landing page, a live dashboard and an HTTPS certificate that renews itself. You can add it to Vector straight away.

You won't touch any code. Everything you choose (the relay's name, what it accepts, who it bans) lives in one settings file. If you later want your own name on the software itself, or your own logo, that's the [Customization Guide](02-customization.md).

```mermaid
flowchart LR
    V["Vector app"] -- "wss://relay.example.com" --> S
    L["Let's Encrypt"] -. "checks the name is yours" .-> S
    subgraph S["Your server · ports 80 and 443"]
        R["Relay, in Docker"] --> D[("Events and<br/>certificate")]
    end
```

## What You Need

- **A server** (a VPS) running Ubuntu 24.04 or Debian 12 or 13, with at least **2 GB of memory**, 2 CPU cores and 20 GB of disk. Building the relay needs about 1.2 GB of memory at its peak. A 1 GB server works too, if you add swap first ([see Troubleshooting](#the-build-stops-with-killed-or-signal-9)).
- **A domain name** you control, and access to its DNS settings. You'll use a name like `relay.example.com`.
- **A way to log in to the server.** On Windows, macOS and Linux the `ssh` command is already built in.
- **An email address** (optional) for Let's Encrypt to warn you if a certificate ever has trouble.

> [!NOTE]
> Throughout this guide, replace `relay.example.com` with your relay's name, `you@example.com` with your email, and `203.0.113.10` with your server's IP address.

## 1. Point Your Domain at the Server

In your domain's DNS settings, add an **A record**:

| Type | Name | Value |
|---|---|---|
| A | `relay` | `203.0.113.10` |

Only add an `AAAA` (IPv6) record as well if you know your server's IPv6 works. An A record on its own is enough.

DNS can take anywhere from a minute to a few hours to spread. Check it from your own computer:

```bash
ping -c 1 relay.example.com
```

When the reply shows your server's IP address, you're ready. Don't skip this check: the certificate step later depends on it.

## 2. Log In & Update

```bash
ssh root@203.0.113.10
apt update && apt upgrade -y
```

The commands in this guide assume you're logged in as `root`. If you log in as a normal user, put `sudo` in front of each one.

## 3. Open the Firewall

Allow SSH (so you don't lock yourself out), then the two web ports:

```bash
apt install -y ufw
ufw allow 22/tcp
ufw allow 80/tcp
ufw allow 443/tcp
ufw enable
```

> [!IMPORTANT]
> Many hosting providers also have a firewall in their own control panel (often called "security groups" or "cloud firewall"). If yours does, open ports **80** and **443** there too.

## 4. Install Docker & Git

Docker runs the relay in its own container, so you don't need to install Rust or anything else.

```bash
curl -fsSL https://get.docker.com | sh
apt install -y git
```

## 5. Download the Relay

```bash
cd ~
git clone https://github.com/VectorPrivacy/magnitude-relay
cd magnitude-relay
```

## 6. Write Your Settings

Every setting is optional, so your file only needs the few lines that make the relay yours. Create it:

```bash
nano relay.toml
```

Paste this in, then change the address, name, description and email:

```toml
[relay]
bind = "0.0.0.0:7777"                     # keep this line as it is
urls = ["wss://relay.example.com"]        # your relay's address

[info]
name = "Kiwi Relay"
description = "A relay for my friends and our Vector communities."
contact = "mailto:you@example.com"

[policy]
banlist = "/etc/magnitude-relay/lists/banlist.txt"

[tls]
enabled = true                            # HTTPS, with a free certificate from Let's Encrypt
email = "you@example.com"
```

Save with `Ctrl + O`, then `Enter`, and exit with `Ctrl + X`.

By turning `[tls]` on, you accept Let's Encrypt's [terms of service](https://letsencrypt.org/repository/). The relay gets the certificate and renews it on its own.

<details>
<summary>What do these lines do?</summary>

| Setting | What it's for |
|---|---|
| `bind` | Where the relay listens inside its container. Leave it as `0.0.0.0:7777`. |
| `urls` | The address people use to reach your relay. The certificate is issued for this name. |
| `name`, `description`, `contact` | What apps and your landing page show about the relay. |
| `banlist` | A file of keys you've banned (it starts empty). See [Ban a Key](#ban-a-key). |
| `[tls]` | Turns on HTTPS. Without it, the relay only speaks plain, unencrypted `ws://`. |

Want to see every setting there is, each one explained? After step 8, this saves them all to `all-settings.toml` for you to read:

```bash
docker compose run --rm --entrypoint sh relay -c 'magnitude-relay init /tmp/all.toml >/dev/null 2>&1 && cat /tmp/all.toml' > all-settings.toml
```

</details>

## 7. Connect Your Settings to Docker

Create two folders: one for your ban list, and one outside the relay's folder for backups. Then hand both to the relay's user inside the container (number `10001`):

```bash
mkdir -p lists ~/relay-backups
touch lists/banlist.txt
chown -R 10001:10001 lists ~/relay-backups
```

Now create `compose.override.yaml` in the same folder. Docker reads it automatically, alongside the `compose.yaml` that came with the relay:

```bash
nano compose.override.yaml
```

```yaml
services:
  relay:
    ports:
      - "80:80"     # certificate checks, and a redirect to https
      - "443:443"   # wss:// and https://
    volumes:
      - ./relay.toml:/etc/magnitude-relay/relay.toml:ro
      - ./lists:/etc/magnitude-relay/lists
      - ~/relay-backups:/backups
    sysctls:
      net.ipv4.ip_unprivileged_port_start: 0   # lets the relay use ports 80 and 443
```

> [!TIP]
> Keeping your changes in `relay.toml` and `compose.override.yaml`, instead of editing `compose.yaml`, means a `git pull` never clashes with your setup.

## 8. Build & Start

```bash
docker compose up -d --build
```

The first build takes several minutes: Docker downloads the Rust toolchain and compiles the relay. Later builds reuse that work and are much quicker.

Then watch the relay start:

```bash
docker compose logs -f relay
```

You're looking for these lines:

```text
Magnitude Relay 0.1.0 (…) listening on 0.0.0.0:7777: 2 reactors, 0 events, ready in 0.01s
tls: https on 0.0.0.0:443, plain http on 0.0.0.0:80 (certificate checks and a redirect to https)
tls: obtained a certificate for relay.example.com (valid until …, validated by tls-alpn-01)
```

Press `Ctrl + C` to stop watching. The relay keeps running.

If you see `tls: could not get a certificate … trying again in 20m` instead, check [Troubleshooting](#the-certificate-wont-arrive).

## 9. Check It Works

Open `https://relay.example.com` in your browser. You should see your relay's landing page, with its name, its live numbers and the addresses to connect on. Add `/dashboard` to the address for the live dashboard:

<p align="center">
  <img src="../assets/dashboard.jpg" alt="The relay's live dashboard" width="720">
</p>

## 10. Add It to Vector

Add your relay's address in Vector's relay settings:

```text
wss://relay.example.com
```

<!-- TODO: link the Vector docs page that shows where to add a relay, with a screenshot. -->

Use `wss://`, not `https://`: apps talk to relays over WebSockets.

That's it: you're running your own relay. 🎉

---

## Everyday Commands

Run these from the relay's folder (`cd ~/magnitude-relay`).

| What | Command |
|---|---|
| See the latest logs | `docker compose logs --tail 50 relay` |
| Restart (after editing `relay.toml`) | `docker compose restart relay` |
| Stop | `docker compose stop relay` |
| Start again | `docker compose start relay` |

### A Shortcut for Relay Commands

The relay has its own commands: counting events, banning keys, backups and more. They run inside the container, which makes them long to type. This adds a `relay` shortcut that works from any folder:

```bash
echo 'relay() { (cd ~/magnitude-relay && docker compose exec relay magnitude-relay --config /etc/magnitude-relay/relay.toml --data /data "$@"); }' >> ~/.bashrc
source ~/.bashrc
```

Now you can run:

```bash
relay stats                     # how much the relay stores
relay count --filter '{}'       # how many events it holds
relay top                       # who used it in the last hour (addresses, never keys)
relay cert                      # the certificate's names and expiry
```

### Ban a Key

```bash
relay banlist add npub1…
relay banlist list
relay banlist remove npub1…
```

The running relay applies a change within about 15 seconds, with no restart. A banned key sees an ordinary, empty relay: what it sends is quietly dropped. To also remove what it stored before the ban, the relay prints the exact `delete` command to run (always try `--dry-run` first).

### Back Up

The relay copies itself while it keeps serving, then checks the copy:

```bash
relay backup /backups/$(date +%F)
```

The backup lands in `~/relay-backups` on your server. Copy that folder somewhere else from time to time (your own computer, for example): a backup on the same server won't help if the server is lost.

To restore a backup, stop the relay, put the backup in place of its data, and start it again:

```bash
docker compose stop relay
docker compose run --rm --entrypoint sh relay -c 'find /data -mindepth 1 -delete && cp -a /backups/2026-12-19/. /data/'
docker compose start relay
```

Change `2026-12-19` to the backup's folder name. This replaces everything the relay holds, so be sure it's the backup you want.

### Update

```bash
cd ~/magnitude-relay
git pull
docker compose up -d --build
```

The relay is back within moments, and apps reconnect on their own.

---

## Troubleshooting

### The certificate won't arrive

The log says `tls: could not get a certificate for relay.example.com: …`. The reason is after the colon. The usual causes:

1. **DNS doesn't point here yet.** `ping -c 1 relay.example.com` must show this server's IP address.
2. **Ports 80 or 443 are closed.** Check `ufw status`, and your provider's own firewall.
3. **Another program already uses port 80 or 443**, such as a web server that came with the server. See [Docker says a port is already in use](#docker-says-a-port-is-already-in-use).

After a failure the relay waits 20 minutes before trying again, and longer after each failure after that. Once you've fixed the cause, don't wait: `docker compose restart relay` tries again straight away.

### The relay won't start because of a settings line

The relay checks `relay.toml` before starting and says exactly what's wrong, for example:

```text
magnitude-relay: relay.toml line 2: unknown setting `bnd` in [relay]; did you mean `bind`?
```

Fix that line, then `docker compose up -d`.

### The build stops with "Killed" or "signal: 9"

The server ran out of memory while compiling. Add 2 GB of swap, then build again:

```bash
fallocate -l 2G /swapfile && chmod 600 /swapfile && mkswap /swapfile && swapon /swapfile
echo '/swapfile none swap sw 0 0' >> /etc/fstab
```

### Docker says a port is already in use

Find out what's using it:

```bash
ss -ltnp | grep -E ':(80|443) '
```

If it's a web server you don't need (often `apache2` or `nginx`), stop it: `systemctl disable --now apache2`. If you do need it, run the relay behind that web server instead: see [docs/nginx.md](../nginx.md) and the [Customization Guide](02-customization.md#8-choose-how-https-works).

### "Permission denied" on port 443

Check that the `sysctls` lines in `compose.override.yaml` are there and indented exactly as shown, then `docker compose up -d`.

### Vector can't connect

- The address must start with `wss://`, and match the one in `urls` exactly.
- Open `https://relay.example.com` in a browser: if the landing page loads, the relay is up.
- Check the dashboard's refusals: by default the relay accepts only what Vector uses, so other apps' public notes are turned away on purpose.

---

## Where Next

- **Your own name and look:** the [Customization Guide](02-customization.md) covers forking, renaming, rebranding and running without Docker.
- **Every setting, explained:** the `all-settings.toml` command in [step 6](#6-write-your-settings) saves the fully commented settings file.
- **What the relay accepts, bans and allowlists:** see [Configuration](../../README.md#configuration) in the README.
