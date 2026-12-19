<p align="center">
  <img src="../assets/guide-customization.png" alt="Customization Guide: Vector Relay Guide for Intermediate Users" width="820">
</p>

# Customization Guide: Rebrand, Build & Deploy

**Level:** Intermediate &nbsp;·&nbsp; **Time:** an afternoon &nbsp;·&nbsp; **You should be comfortable with:** git, a terminal, editing files

This guide takes you from the Magnitude Relay source to **your own relay software**: your name, your logo and colors, the event kinds you choose, built from your own fork and running as a proper service on your server. It also covers how to keep your fork up to date as Magnitude improves.

Throughout, the example fork is called **Kiwi Relay** (`kiwi-relay`) and lives at `github.com/kiwi-dev/kiwi-relay`. Swap in your own names as you go.

## Do You Need a Fork?

Maybe not. A lot can be changed without touching the code at all:

| You want to… | Settings file is enough | Needs a fork |
|---|:---:|:---:|
| Give your relay its own name, description, icon and contact | ✅ | |
| Choose which event kinds it accepts, and set its limits | ✅ | |
| Ban keys, or let your own accounts publish anything | ✅ | |
| Turn on HTTPS, Tor or I2P addresses, sync with other relays | ✅ | |
| Replace the logo, colors and look of its pages | | ✅ |
| Rename the software itself ("Runs Kiwi Relay") | | ✅ |
| Change how the relay behaves in code | | ✅ |

If everything you want is ticked under **Settings file is enough**, the [Self-Hosting Guide](01-self-hosting.md) is all you need.

## 1. The Rules for Forks

Forking is welcome: it's one of the reasons the source is open. The code and the brand are covered by two different things, though.

**The code** is under the [AGPL-3.0](../../LICENSE). Change it however you like, for any purpose, including commercially. The one condition: if other people use your **modified** relay over the network, you must offer them its source code, under the same license.

**The names and logos** (Vector, Magnitude, Concord, the Vector mark and its colors) are trademarks of Formless Labs, and the AGPL doesn't cover them. From [TRADEMARK.md](../../TRADEMARK.md), a fork should:

| ✅ Do | ❌ Don't |
|---|---|
| Give it your own name: **Kiwi Relay** | Call it "Magnitude EU", "Vector Relay Asia" or "Magnitude Plus" |
| Use your own logo, wordmark and colors | Use the Vector mark as your relay's icon or avatar |
| Say "based on Magnitude Relay" in your README | Call it "official", "certified" or "approved by Vector" |
| Say it "works with Vector" if it does | Present it as one of Vector's relays |
| Keep your source public, as the AGPL asks | Ship a modified build under the Magnitude name |

Not sure about a name? Ask before you launch: `info@vectorapp.io`.

## 2. Fork & Clone

On GitHub, open [VectorPrivacy/magnitude-relay](https://github.com/VectorPrivacy/magnitude-relay) and select **Fork**. Then, on your server or your own computer:

```bash
git clone https://github.com/kiwi-dev/kiwi-relay
cd kiwi-relay
git remote add upstream https://github.com/VectorPrivacy/magnitude-relay
```

`upstream` is how you'll bring in Magnitude's improvements later ([step 10](#10-stay-up-to-date)).

## 3. Rename It

### The name

Open `crates/relay-server/src/brand.rs` and change three lines:

```rust
/// Human-facing name (NIP-11 `name` default, logs, `--help`).
pub const NAME: &str = "Kiwi Relay";

/// Short lowercase form for paths and service names.
pub const SLUG: &str = "kiwi-relay";

/// NIP-11 `software`.
pub const SOFTWARE_URL: &str = "https://github.com/kiwi-dev/kiwi-relay";
```

`NAME` appears on your landing page footer ("Runs Kiwi Relay"), in the logs and `--help`. `SOFTWARE_URL` is what apps see as your relay's software, so point it at your fork.

### The program

The program is called `magnitude-relay`, and that name also appears in the tests, the Dockerfile and `compose.yaml`. Rename it in all of them at once:

```bash
grep -rl "magnitude-relay" crates/relay-server/Cargo.toml crates/relay-server/tests crates/relay-bench/tests Dockerfile compose.yaml \
  | xargs sed -i 's/magnitude-relay/kiwi-relay/g'
```

> [!IMPORTANT]
> Don't skip the tests folders: they start the program by its name, so a partial rename makes `cargo test` fail.

Prefer an editor? In VS Code, search for `magnitude-relay` across the project (`Ctrl + Shift + F`) and replace it in those same files: `crates/relay-server/Cargo.toml`, every file in `crates/relay-server/tests/`, `crates/relay-bench/tests/integration.rs`, `Dockerfile` and `compose.yaml`.

The README, `docs/` and `deploy/relays/` mention the old name too. Rewrite your README as your own, and update `deploy/relays/` only if you'll use those scripts.

### The default description (optional)

A relay with no `description` in its settings says "A relay for Vector." If yours still serves Vector, that's accurate and fine to keep. To change it, search `crates/relay-server/src/config.rs` for `A relay for Vector.`: it appears four times (the default, the settings template and two tests), and all four must match.

## 4. Make It Look Like Yours

The landing page and dashboard are built into the program, in `crates/relay-server/src/`. Change these files, then rebuild ([step 6](#6-build--test)).

| File | What it is | What to change |
|---|---|---|
| `web/mark.svg` | The logo at the top of the landing page | Your logo |
| `web/word.svg` | The wordmark under it | Your name, as an SVG |
| `web/landing.html` | The landing page | Its colors |
| `dashboard.html` | The live dashboard | Its chart colors |
| `web/rubik.woff2` | The font (Rubik, free under the SIL Open Font License) | Optional: keep it or use your own |

### Your logo and wordmark

Both SVGs are placed straight into the page, so a few details matter:

- **Keep the class on the outer `<svg>` tag:** `class="mark"` on the logo and `class="word"` on the wordmark. The page uses them for size and placement.
- **Sizes:** the logo shows 124 px wide (64 px on phones) and gently floats with a glow behind it. The wordmark shows 118 px wide. Both keep their own proportions, from their `viewBox`.
- **Color:** draw the wordmark in `fill="currentColor"` and it follows the page's text color.
- **Unique ids:** both SVGs sit in the same page, so any gradient or clip-path `id`s must not repeat between them.
- **Accessibility:** set the wordmark's `aria-label` to your name, for example `aria-label="Kiwi Relay"`.

### Your colors

In `web/landing.html`, the colors are set near the top, in `:root`:

```css
--green: #59fcb3; --green-2: #33db98; --green-3: #2b976c; --orange: #fca559;
```

Change those to yours. The glow and the highlights use the same green written another way, as `rgba(89, 252, 179, …)`, on nine more lines: search for `89, 252, 179` and swap in your color's red, green and blue values, keeping each line's last number (the transparency).

In `dashboard.html`, the chart colors are `--series-1`, `--series-2` and `--series-3`. They're set three times (for light mode, and twice for dark mode), so search for `--series-` and change every match.

### A link to your source

Your modified relay must offer its source to the people who use it. The simplest way: link it from the landing page's footer, in `web/landing.html`:

```html
<span>Runs {{SOFTWARE}} {{VERSION}} &middot; <a href="https://github.com/kiwi-dev/kiwi-relay">Source code</a></span>
```

Then keep your fork public, and keep the `LICENSE` file as it is.

## 5. Decide What It Accepts

This part is settings, not code. Keeping your choices in `relay.toml` rather than changing the code's defaults makes [updating](#10-stay-up-to-date) much easier.

| You want | In `relay.toml` |
|---|---|
| Only what Vector uses (the default) | `kinds = "vector"` |
| Vector, plus public notes and reactions | `kinds = "vector"` and `allow_kinds = [1, 7]` |
| A general relay, every kind | `kinds = "all"` |
| Exactly the kinds you list | `kinds = [0, 1, 7, 1059]` |
| Never a certain kind, whatever else says | `deny_kinds = [7]` |
| Your own accounts may publish anything | `allowlist = "/etc/kiwi-relay/lists/allowlist.txt"` |

These all go under `[policy]`. The full list of settings, each one explained, comes from `kiwi-relay init` (below).

> [!WARNING]
> Vector asks a lot of a relay: thousands of authors in one filter, history pages of up to 5,000 events, Concord messages of up to 64 KiB. Lowering `max_event_bytes` or anything under `[limits]` below the defaults can silently cut off part of a Vector user's history. Lower them only on a small private relay.

## 6. Build & Test

On a fresh Debian or Ubuntu machine, install the build tools and Rust first:

```bash
apt install -y build-essential git curl
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
source ~/.cargo/env
```

Then run the tests, and build:

```bash
cargo test --workspace
RELAY_BUILD_REV=$(git rev-parse --short HEAD) cargo build --release --locked -p relay-server
```

Your program is now `target/release/kiwi-relay`. `RELAY_BUILD_REV` stamps it with the commit it was built from, so the landing page footer and `/stats` show exactly which version is running.

On a 2-core machine, the full test run takes about 4 minutes and the release build under 2. The build needs about 1.2 GB of memory at its peak (add swap on a 1 GB server, as in the [Self-Hosting Guide](01-self-hosting.md#the-build-stops-with-killed-or-signal-9)).

> [!TIP]
> Prefer Docker? The Dockerfile builds your renamed fork as it is. Follow the [Self-Hosting Guide](01-self-hosting.md) from step 6, writing `kiwi-relay` wherever it says `magnitude-relay` (in `relay.toml`, `compose.override.yaml` and the `relay` shortcut).

## 7. Run It as a Service

A **service** starts the relay when the server boots and restarts it if it ever stops. These steps match how Vector runs its own relays ([deploy/relays/](../../deploy/relays/)).

Create the relay's own user, its folders and its settings:

```bash
useradd --system --home /var/lib/kiwi-relay --shell /usr/sbin/nologin kiwi-relay
install -d -o kiwi-relay -g kiwi-relay -m 0700 /var/lib/kiwi-relay /var/lib/kiwi-relay-backups
install -d -o kiwi-relay -g kiwi-relay /etc/kiwi-relay/lists
touch /etc/kiwi-relay/lists/banlist.txt && chown kiwi-relay:kiwi-relay /etc/kiwi-relay/lists/banlist.txt
install -m 0755 target/release/kiwi-relay /usr/local/bin/kiwi-relay
kiwi-relay init /etc/kiwi-relay/relay.toml
nano /etc/kiwi-relay/relay.toml
```

`init` writes every setting, commented out at its default. Delete the `# ` in front of a line to change it. At least set `urls`, `name`, `description` and `contact`, plus `banlist = "/etc/kiwi-relay/lists/banlist.txt"`, and your choice of HTTPS from [step 8](#8-choose-how-https-works).

Now save this as `/etc/systemd/system/kiwi-relay.service`:

```ini
[Unit]
Description=Kiwi Relay (Nostr)
After=network-online.target
Wants=network-online.target

[Service]
User=kiwi-relay
Group=kiwi-relay
ExecStart=/usr/local/bin/kiwi-relay --config /etc/kiwi-relay/relay.toml --data /var/lib/kiwi-relay serve
KillSignal=SIGTERM
TimeoutStopSec=60
Restart=on-failure
RestartSec=1
LimitNOFILE=1048576
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ReadWritePaths=/var/lib/kiwi-relay /var/lib/kiwi-relay-backups
# Only with the relay's own HTTPS (step 8, option A): lets it use ports 80 and 443 without root.
AmbientCapabilities=CAP_NET_BIND_SERVICE

[Install]
WantedBy=multi-user.target
```

Start it, and follow its log:

```bash
systemctl daemon-reload
systemctl enable --now kiwi-relay
journalctl -u kiwi-relay -f
```

`TimeoutStopSec=60` matters: on a clean stop the relay writes its newest index entries to disk, so give it the time.

### A shortcut for relay commands

The relay's commands (`stats`, `count`, `top`, `banlist`, `backup` and the rest) should run as the relay's own user, so the files they touch stay its own. This adds a `kr` shortcut:

```bash
echo 'kr() { runuser -u kiwi-relay -- /usr/local/bin/kiwi-relay --config /etc/kiwi-relay/relay.toml --data /var/lib/kiwi-relay "$@"; }' >> ~/.bashrc
source ~/.bashrc

kr stats
kr banlist add npub1…
kr backup /var/lib/kiwi-relay-backups/$(date +%F)
```

Backups are written by the running relay, which may only write to its two folders in `/var/lib`: that's why `ReadWritePaths` lists the backups folder. Copy backups off the server from time to time.

## 8. Choose How HTTPS Works

Apps connect with `wss://`, so your relay needs HTTPS. Pick one:

| | **A. The relay's own HTTPS** | **B. Behind Caddy** | **C. Behind nginx** |
|---|---|---|---|
| Best when | The server only runs the relay | You host websites too, and want it simple | You already run nginx |
| Moving parts | One program | Two | Two |
| Certificates | The relay gets and renews them | Caddy does | You do (often certbot) |

### A. The relay's own HTTPS

In `relay.toml`:

```toml
[relay]
urls = ["wss://relay.example.com"]

[tls]
enabled = true
email = "you@example.com"
```

Keep the `AmbientCapabilities` line in the service. Open ports 80 and 443 in your firewall, and point your domain at the server first (DNS). The relay logs `tls: obtained a certificate for relay.example.com` when it's done, and `kr cert` shows the certificate's expiry any time.

### B. Behind Caddy

Caddy gets certificates on its own and handles WebSockets without extra setup. [Install Caddy](https://caddyserver.com/docs/install), then put this in `/etc/caddy/Caddyfile`:

```caddyfile
relay.example.com {
    reverse_proxy 127.0.0.1:7777
}
```

In `relay.toml`, keep the relay facing only this machine, and tell it where Caddy puts each user's real address:

```toml
[relay]
bind = "127.0.0.1:7777"
urls = ["wss://relay.example.com"]
real_ip_header = "x-forwarded-for"
```

Then `systemctl reload caddy`, and remove the `AmbientCapabilities` line from the relay's service (it doesn't need ports 80 or 443 here).

> [!IMPORTANT]
> Without `real_ip_header`, every user arrives from Caddy's address, and the per-address limits treat all of them as one. The relay uses the last address in the header, which is always the one Caddy adds itself, so users can't fake theirs. Keep `bind` on `127.0.0.1`, so nobody can reach the relay except through Caddy.

### C. Behind nginx

See [docs/nginx.md](../nginx.md). It also shows the faster Unix socket setup.

## 9. Check Everything

- `https://relay.example.com` shows your landing page, with your logo, colors, name and source link, and "Runs Kiwi Relay" in the footer.
- `https://relay.example.com/dashboard` shows the live dashboard in your colors.
- `curl -s https://relay.example.com/stats` shows `"software":"Kiwi Relay"` and the commit you built.
- Your relay works when added to Vector, at `wss://relay.example.com`.

## 10. Stay Up to Date

Magnitude keeps improving. To bring those changes into your fork:

```bash
git fetch upstream
git merge upstream/master
```

If the merge stops on a conflict, it's almost always in a file you rebranded (`brand.rs`, the SVGs, `landing.html`): keep your version of the lines you changed. Then rename anything new upstream added, test and build:

```bash
grep -rl "magnitude-relay" crates/relay-server/Cargo.toml crates/relay-server/tests crates/relay-bench/tests Dockerfile compose.yaml \
  | xargs -r sed -i 's/magnitude-relay/kiwi-relay/g'
cargo test --workspace
RELAY_BUILD_REV=$(git rev-parse --short HEAD) cargo build --release --locked -p relay-server
```

Install it, keeping the version that runs now in case you need to go back:

```bash
cp /usr/local/bin/kiwi-relay /usr/local/bin/kiwi-relay.prev
install -m 0755 target/release/kiwi-relay /usr/local/bin/kiwi-relay
systemctl restart kiwi-relay
journalctl -u kiwi-relay -n 20
```

Something wrong? Go back in seconds:

```bash
install -m 0755 /usr/local/bin/kiwi-relay.prev /usr/local/bin/kiwi-relay
systemctl restart kiwi-relay
```

Finally, `git push` so your public fork matches what your relay runs.

Running several relays? [deploy/relays/](../../deploy/relays/) is how Vector upgrades its own, one relay at a time, with health checks and automatic rollback. It works for forks too, once you rename it there.

## Your Fork Checklist

- [ ] A name of your own, not one that leads with "Magnitude" or "Vector"
- [ ] `brand.rs`: `NAME`, `SLUG` and `SOFTWARE_URL`
- [ ] The program renamed in `Cargo.toml`, the tests, the `Dockerfile` and `compose.yaml`
- [ ] Your own `mark.svg` and `word.svg`
- [ ] Your colors in `landing.html` and `dashboard.html`
- [ ] A source link in the landing page footer, and your fork kept public
- [ ] A README that says "based on Magnitude Relay"
- [ ] `cargo test --workspace` passes
- [ ] Running as a service, with HTTPS
- [ ] `upstream` set up, so you can keep up with Magnitude
