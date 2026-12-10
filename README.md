<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="branding/logo-dark.svg">
    <img src="branding/logo.svg" alt="Waymark Proxy" width="420">
  </picture>
</p>

<p align="center">
  A self-hosted reverse proxy with active/standby high availability, real health checks, firewall-style access control and static file caching, managed from a web UI.
</p>

Waymark Proxy ("Waymark") is a reverse proxy for homelabs and small networks. It terminates TLS for your sites, gets and renews certificates, routes each hostname to one or more destination servers, proxies TCP and UDP services, and can run as an active/standby cluster that shares floating IP addresses. Everything is managed from a web UI; there are no configuration files to edit.

<p align="center">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/overview-dark.png">
  <img src="docs/screenshots/overview.png" alt="Waymark status dashboard: a live traffic flow diagram from clients through proxy rules to destinations, realtime network graphs, and request, visitor, bandwidth and error totals">
</picture>
</p>

- [Why Waymark](#why-waymark)
- [Screenshots](#screenshots)
- [How it compares](#how-it-compares)
- [Features](#features)
- [Requirements](#requirements)
- [Install](#install)
- [Quick start: your first proxy](#quick-start-your-first-proxy)
- [High availability (optional)](#high-availability-optional)
- [Logs and syslog](#logs-and-syslog)
- [Web application firewall](#web-application-firewall)
- [Traffic capture](#traffic-capture)
- [Upgrading](#upgrading)
- [Building from source](#building-from-source)
- [Where your data lives](#where-your-data-lives)
- [License and credits](#license-and-credits)

## Why Waymark

- **No single point of failure.** Two to four nodes share up to 16 floating IPs through keepalived, and the standby nodes keep an exact copy of the active node's configuration, certificates and admin accounts. If the active node fails, another takes over within about 10 seconds, already configured. All of it is set up from the web UI, and updates roll through the cluster one node at a time.
- **Real health checks.** Each proxy rule checks its destinations actively (HTTP, TCP or ping, with your own interval and thresholds) and passively (watching real traffic for errors and timeouts). Failed destinations leave load balancing at once, and visitors get a clear "down" page instead of a timeout. TCP and UDP proxies get the same destination pools and checks.
- **Access control that works like a firewall.** Ordered ACLs of allow, deny and drop rules, matched top down with a default deny, by address, range, wildcard or country, with "not" and with reusable objects that can contain other objects. A test box shows which rule decides for any address, and Waymark refuses a change that would lock you out of its own admin console.
- **See what passed through.** Capture traffic from the web UI, on the client side, the destination side or both, with HTTPS shown decrypted, and open it in Wireshark.
- **Faster sites with static file caching**, per rule, in memory, honouring the destination's cache headers.
- **Everything else in the same web UI:** certificates (ACME with HTTP or DNS challenges and reusable DNS credential sets), load balancing, SSO, redirects, maintenance mode, a live status dashboard, sending logs to syslog servers, and installing updates with automatic roll back.
- **Hardened and focused.** Waymark runs as an unprivileged user; the only root component is a small helper that checks every HA setting before writing keepalived's config. Passwords are stored with bcrypt, and code scanning (CodeQL) and `govulncheck` run on every change. There are no network scanners, web terminals or forward proxies built in: it is a reverse proxy and nothing else.
- **One binary, no dependencies** beyond keepalived for HA: no database server, no containers required.

## Screenshots

### Proxy rules

HTTP, TCP and UDP rules in one list, with each rule's ACL, destinations, health, load balancing, caching and tags.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/proxy-rules-dark.png">
  <img src="docs/screenshots/proxy-rules.png" alt="Proxy Rules page listing HTTP, TCP and UDP rules with their ACLs, destinations, health status, load balancing, caching and tags">
</picture>

### Access control

An ACL is checked top down like a firewall rule set. Each rule shows its hit count, and the test box shows which rule decides for any address.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/acl-editor-dark.png">
  <img src="docs/screenshots/acl-editor.png" alt="ACL editor showing ordered allow and deny rules with sources, comments, hit counts and an address test box">
</picture>

### Reusable objects

Objects are named lists of addresses, ranges and countries, and can contain other objects. The page shows which ACLs and objects use each one.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/objects-dark.png">
  <img src="docs/screenshots/objects.png" alt="Objects page listing address objects, including an object that contains two others, and the ACLs that use them">
</picture>

## How it compares

Out of the box, in each project's free, open-source edition, at the time of writing:

| | Waymark | Nginx Proxy Manager | Traefik | Caddy |
|---|---|---|---|---|
| Configured from | Web UI | Web UI | Files, labels or API (read-only dashboard) | Config file or API |
| Automatic certificates (HTTP and DNS challenges) | Yes | Yes | Yes | Yes |
| Built-in active/standby failover with config sync | Yes | No | No | No |
| Load balancing across several destinations | Weighted, least connections, sticky sessions | No | Yes | Yes |
| Destination health checks | Active and passive | No | Active and passive | Active and passive |
| IP and country access control | Ordered allow/deny/drop ACLs with nested objects | Allow/deny access lists (IP) | IP allowlist (countries via plugins) | IP matchers in config (countries via plugins) |
| TCP/UDP proxying | Yes, with load balancing and health checks | Yes | Yes | Plugin |
| Static file caching | Built in, honours cache headers | Per-host toggle | Plugin | Plugin |
| Decrypted traffic capture (pcapng) | Built in | No | No | No |
| Updates | From the web UI, with automatic roll back | New container image | New binary or image | New binary or image |

Traefik and Caddy are excellent when your configuration lives in files or container labels, and Nginx Proxy Manager is a friendly single-node web UI. Waymark is for people who want a web UI and high availability, health checks and fine-grained access control without assembling them themselves.

## Features

**High availability**
- **Active/standby clusters** (2 to 4 nodes) sharing up to 16 floating IPs managed by keepalived. The floating IP moves to a healthy node within about 10 seconds when Waymark stops answering, keepalived stops or the machine goes down.
- **Configured from the web UI.** Waymark itself runs unprivileged. A small root-owned helper validates the settings, writes keepalived's config from a fixed template, tests it and reloads keepalived.
- **Configuration sync.** Standby nodes copy the active node's configuration (proxy rules, certificates and keys, ACLs, admin accounts, settings) over TLS, authenticated with a shared cluster key. Standby nodes are read-only, so changes are made in one place.
- **Cluster overview** on the HA page and the Status page: each node's role, health, sync state and version.
- **Manual switch-over** from the HA page: **Make active** moves the floating IPs to a healthy standby in a few seconds, without restarting anything.
- Failovers are reported plainly ("Failed over to waymark02 · waymark01 unreachable"), and the HA page checks that the installed root helper matches the Waymark version.
- Automatic certificate renewal runs only on the active node.

**Health checks** (per proxy rule)
- Active checks: HTTP GET or HEAD (with expected status codes and optional "response must contain" text), TCP connect or ICMP ping, with interval, timeout and failure and recovery thresholds.
- Passive monitoring of real traffic (5xx responses, timeouts, connection failures).
- Destinations that fail are taken out of load balancing. When all destinations of a rule are down, visitors get a "Web server is down" page at once instead of waiting for a timeout. Virtual directories can be checked too.
- The **Health & Uptime** page and the Status page's **Destination Health** panel show every destination's state and history.

**Load balancing and Layer 4 (TCP/UDP) proxying**
- **Load balancing** works the same for HTTP and Layer 4 proxy rules: a weight per destination (0 makes it a backup), each one can be turned off, weighted or least connections balancing, and sticky sessions (a cookie for HTTP, the client IP address for Layer 4).
- **Layer 4 rules** (TCP, UDP or both) are on the same **Proxy Rules** page as HTTP rules, with a start/stop slider, quick search and their own editor. A TCP connection that can't reach its destination is retried on the next one, and with no healthy destination new connections are closed at once.
- **Layer 4 health checks:** TCP connect, TCP send-and-expect (e.g. a banner or a PING/PONG), UDP send-and-expect, or ping, plus passive monitoring of failed connections. Optionally close open connections to a destination when it goes down.
- **One list for every proxy rule:** **Proxy > Proxy Rules** shows HTTP and Layer 4 rules together, with a Type column, All / HTTP / TCP / UDP buttons, tag filter and quick search. Every destination shows its health, and Details shows whether caching is on and its hit rate.
- **An HTTP rule can answer on one floating IP only** (rule editor, **Listen On**), for example to keep internal sites off the public floating IP.

**Access control**
- **ACLs** (**Access > ACLs**): ordered lists of rules, checked top down for the client's address; the first match decides and an address no rule matches is denied. Rules can be added, dragged into a new order and turned on or off one at a time. Each rule's source is any address, an address, CIDR, range or IPv4 wildcard, a country, or an object, optionally inverted with **Not**.
- **Allow, deny or drop:** deny answers HTTP with a 403 page and closes TCP connections; drop closes HTTP connections without an answer (HTTP/2 and HTTP/3 streams are reset) and resets TCP connections. Refused requests are logged with the ACL and rule that refused them.
- **Objects** (**Access > Objects**): named lists of addresses, ranges, countries and other objects, used as rule sources. The built-in **Private networks** object covers private, loopback and link-local addresses and the server's public address.
- Each HTTP or Layer 4 proxy rule uses one ACL; one ACL can serve many proxy rules. Hit counts, a test box and warnings about rules that may not do what they look like are in the ACL editor.
- **Lock-out protection:** when you use the admin console through Waymark's proxy, a change that would deny your own address on it is refused.
- **Trusted proxies:** per proxy rule, use the client address forwarded by a CDN or load balancer in front of Waymark for ACLs, rate limiting and logs.
- **SSO and authentication:** OAuth2/OpenID Connect, forward auth (Authelia, Authentik and similar) and the built-in Waymark Auth with users, groups and passkeys, plus basic auth per rule.
- **CAPTCHA** per HTTP rule (rule editor, **Security**): Cloudflare Turnstile or Google reCAPTCHA v2 or v3, for the whole site or chosen paths. See [CAPTCHA_FEATURE.md](CAPTCHA_FEATURE.md).
- **Web application firewall** (**Access > Firewall (WAF)**): the OWASP Core Rule Set inspects requests for SQL injection, cross-site scripting, path traversal and other attacks, per rule in Detect or Block mode, with an events page, exclusions made from an event, a Status page panel and alerts in the system log and syslog. See [Web application firewall](#web-application-firewall).

**Certificates**
- ACME certificates from Let's Encrypt or another CA, with HTTP or DNS challenges and automatic renewal. Certificates renew when a third of their lifetime is left (at most 30 days before they expire), or earlier when the CA asks through ACME Renewal Information (ARI). Each certificate shows its next renewal and the result of the last attempt; failures also show on the Status page.
- **Installed Certificates** lists each certificate's host names, source (ACME, uploaded or self-signed by Waymark), expiry, key, renewal state and the host names it serves; a certificate's details show its chain, serial and fingerprint. Uploads are checked before they are saved: the key must match the certificate, expired certificates are refused, the chain is put in order, and missing intermediates or untrusted chains are pointed out. PEM files (separate or one bundle), pasted PEM text and PFX/PKCS#12 files are accepted.
- The rule editor's TLS page shows the certificate each host name gets, and warns when none covers it.
- **Certificate key type** (**Certificates > TLS Settings**): ECDSA P-384 (the default), RSA 2048, RSA 3072 or RSA 4096, for new and renewed ACME certificates and the self-signed certificates Waymark creates. The certificate list shows each certificate's key and flags ECDSA P-256 keys, including CAs in the chain, which Chrome stops trusting on March 15, 2027.
- **Post-quantum key exchange:** TLS 1.3 connections use the hybrid X25519MLKEM768 with clients that offer it (current Chrome, Edge and Firefox), and X25519 or P-256, P-384 or P-521 with others (Go's defaults).
- **DNS credential sets** for DNS challenges: save a provider token once and use it for any number of certificates.
- **TLS profiles** after Mozilla's guidelines (**Certificates > TLS Settings**): Modern (TLS 1.3 only), Intermediate (TLS 1.2 limited to forward-secret AEAD cipher suites; the default for new installs), Compatible (Go's default suites, including CBC) or Legacy (adds TLS 1.0 and 1.1). **Exceptions** give clients from chosen addresses, networks, countries or ACL objects a different profile, and failed handshakes are logged with the reason.
- After adding a proxy rule, Waymark offers to get its certificate through the same ACME tool.
- **Destinations with their own certificates:** besides the system's CAs, a destination's certificate can be checked against a CA you paste in (such as an internal CA) or pinned by its SHA-256 fingerprint, instead of turning verification off. **Read the destination's certificate** in the destination editor shows what it sends.

**Static file caching**
- Per-rule in-memory caching of static files (CSS, JS, images, fonts, media). Honours the destination's `Cache-Control` and `Expires`, revalidates expired files, supports `Vary`, shares one memory limit, and has per-rule statistics and a purge button.

**Operations**
- **Updates from the web interface.** Waymark checks GitHub for a new release daily. **Install** downloads it, verifies its SHA-256 checksum and that it starts, and restarts Waymark; if the new version doesn't stay up, the previous one is put back automatically. In a cluster, **Rolling update** updates every node one at a time without you choosing when the floating IPs move.
- **Traffic capture** (**Monitoring > Traffic Capture**): record HTTP and Layer 4 proxy traffic as a pcapng file for Wireshark, filtered by rule, host or client, on the client side, the destination side or both. HTTPS is shown decrypted, with an option to hide credentials.
- **Logs where you want them.** System logs and traffic (request) logs can each go to the log file, to up to 8 syslog servers (UDP, TCP or TLS; RFC 5424, RFC 3164 or JSON), to both, or to neither.
- **Maintenance mode** per rule: visitors get a "Down for maintenance" page (HTTP 503 with `Retry-After`) with your message.
- **A status dashboard** with panels you can show, hide, move and resize (saved for every browser and synced across HA nodes), including destination health, cache hit rate and memory, the HA cluster and each node's traffic and resource use.
- **GeoIP lookups can be turned off**, saving about 170 MB of memory when you don't use country rules.
- **Also included:** redirects, virtual directories, custom headers, and a static web server with WebDAV.

**Security**
- Passwords (admin accounts, Waymark Auth users, basic auth and WebDAV) are stored with bcrypt.
- Redirects after SSO login stay on the protected host, error pages load no third-party scripts, and the web UI escapes the values it shows.
- Cross-site request protection uses Go's standard `CrossOriginProtection`.
- CI runs vet, tests, `govulncheck` and CodeQL on every change and builds with the latest Go 1.26 patch release.

See [CHANGELOG.md](CHANGELOG.md) for what changed in each release.

## Requirements

- Linux on x86-64 (`linux/amd64`). Releases are built and tested for Debian 13; other systemd-based distributions should work. Other platforms can be [built from source](#building-from-source).
- systemd (the instructions below use it, and HA needs it).
- Ports 80 and 443 free for the proxy, and a port for the admin UI (8000 by default).
- Optional: outbound HTTPS to `api.github.com` and `github.com` for update checks and updates from the web interface, and to `cdn.jsdelivr.net` for GeoIP database updates (**System > Settings**).
- For high availability: [see below](#high-availability-optional).

## Install

These steps install Waymark in `/opt/waymark`, running as an unprivileged `waymark` user. Run them as a user with `sudo`.

**1. Create the service user and folder**

```bash
sudo useradd --system --home-dir /opt/waymark --shell /usr/sbin/nologin waymark
sudo install -d -o waymark -g waymark -m 0750 /opt/waymark
```

**2. Download the binary** from the [latest release](https://github.com/rtadams89/waymark-proxy/releases/latest) and check it:

```bash
cd /tmp
curl -fLO https://github.com/rtadams89/waymark-proxy/releases/latest/download/waymark_linux_amd64
curl -fLO https://github.com/rtadams89/waymark-proxy/releases/latest/download/waymark_linux_amd64.sha256
sha256sum -c waymark_linux_amd64.sha256
sudo install -o root -g root -m 0755 waymark_linux_amd64 /opt/waymark/waymark
/opt/waymark/waymark -version
```

Waymark keeps its data next to the binary in `/opt/waymark` (see [Where your data lives](#where-your-data-lives)). Because that folder belongs to the `waymark` user, Waymark can replace the binary when you [update from the web interface](#upgrading), whoever owns the file itself. If you'd rather the service could never change its own binary, install it in a root-owned folder such as `/usr/local/bin` (and point `ExecStart` there); then update by hand.

**3. Create the systemd service** as `/etc/systemd/system/waymark.service`:

```ini
[Unit]
Description=Waymark Proxy
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=waymark
Group=waymark
WorkingDirectory=/opt/waymark
# Admin UI on localhost only; see "Reaching the admin UI" below
ExecStart=/opt/waymark/waymark -port=127.0.0.1:8000
Restart=on-failure
RestartSec=5
# Bind ports 80 and 443 without running as root
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ReadWritePaths=/opt/waymark
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
```

ICMP health checks use unprivileged ping sockets, which systemd allows by default. If they fail with a permission error, add `CAP_NET_RAW` to both capability lines.

**4. Start it**

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now waymark
sudo systemctl status waymark
```

**Reaching the admin UI.** On first start Waymark creates a proxy rule for its own admin UI, so you can open it at `https://<this machine's address>/` (or its DNS name). It uses a self-signed certificate at first, so the browser warns once. With `-port=127.0.0.1:8000` the admin UI itself only listens on the machine, and this rule is the way in from the network. You can also use an SSH tunnel and browse to `http://localhost:8000`:

```bash
ssh -L 8000:127.0.0.1:8000 you@your-waymark-host
```

To listen on all interfaces instead, use `-port=:8000` and limit access with your firewall.

**The admin console rule.** Waymark keeps this rule working:
- It answers on this machine's address and DNS name (guessed on first start; change them in the rule's editor). With HA on, it answers on every floating IP and node address and their DNS names (set on **System > High Availability**). Waymark adds and removes these as nodes and floating IPs come and go.
- It sends requests to the admin UI's own listener (`-port`).
- It cannot be disabled or deleted. Its destination, authentication, virtual directories, headers, health checks and listening addresses are fixed, and no other rule can take one of its hosts.
- You can change its main domain, add aliases, and choose its certificate, ACL, caching, logging and tags. An ACL change that would block the computer you are using is refused.
- If it ever stops working, run `sudo -u waymark /opt/waymark/waymark -reset-admin-rule` (with the same `-port` as the service) and restart Waymark. This rebuilds the rule with a new self-signed certificate and the Allow all ACL. With HA, do it on the active node.

**5. Create the admin account.** The first visit shows **Account Setup**: choose a username and password, and enter the setup code. Waymark writes the code to its log when it starts without an admin account, so only someone who can read the log on this machine can create the account:

```sh
sudo journalctl -u waymark | grep "setup code"
```

The code changes every time Waymark starts. You can also create the account at the terminal instead (see below).

**Forgot the admin password?** Stop Waymark and set it at the terminal, in Waymark's folder and as its user. This also adds an account if you enter a new name, and signs everyone out of the admin console:

```sh
sudo systemctl stop waymark
cd /opt/waymark && sudo -u waymark ./waymark -set-admin-password
sudo systemctl start waymark
```

With HA, do this on the active node; the other nodes copy the admin accounts from it.

## Quick start: your first proxy

This example publishes an app running at `http://10.0.0.20:8080` as `https://app.example.com`.

1. **Point DNS at Waymark.** Create an `A` record for `app.example.com` with Waymark's IP address (the floating IP if you run HA).
2. **Check that the proxy is running.** **Status** shows a warning at the top when the HTTP proxy is not running (for example because another program uses port 443). Port 80 is served too and redirects to HTTPS.
3. **Set up certificates.** Open **Certificates > ACME and Auto-Renew**, enter an email address and turn on automatic renewal. Then click **Open ACME Tool** and request a certificate for `app.example.com`:
   - **HTTP challenge**: works when the name is reachable from the internet on port 80.
   - **DNS challenge**: also works for internal-only names. Pick your DNS provider and save its API token as a credential set (**Certificates > DNS Credentials**) so other certificates can reuse it.
4. **Create the proxy rule.** Under **Proxy > Proxy Rules**, click **Add Proxy Rule** and choose **HTTP**:
   - **Matching Keyword / Domain**: `app.example.com`
   - **Destination IP Address or Domain Name with port**: `10.0.0.20:8080`
   - **Destination requires TLS**: off (the app speaks plain HTTP)
   - **Enable health checks**: on (the default)
   - Click **Create HTTP Rule**.
5. **Open `https://app.example.com`.** The rule now appears under **Proxy > Proxy Rules**. Edit it there to add more destinations for load balancing, adjust health checks, turn on static file caching, choose an ACL or SSO, or put it into maintenance mode.

Tips:
- For an app that uses HTTPS itself, turn on **Destination requires TLS**. If it has a self-signed or internal certificate, pin it or add its CA in the destination editor (**Read the destination's certificate** shows what it sends); **Ignore TLS/SSL Verification Error** turns checking off.
- For HTTPS destinations you can choose, per destination server (**Destinations > Edit Destinations**, edit the destination), which name the certificate is checked against and sent as SNI:
  - **Automatic**: the "Host" header override if set, otherwise the destination's address. For an IP address, the host name the client asked for.
  - **Destination server name**: the host name or IP address in the destination address, for a destination with its own certificate.
  - **Proxy host name**: the host name the client asked for, for a destination that serves the public site's certificate.
- Hostnames that match no rule get the **Default Site** (**Proxy > Default Site**): an error page, a redirect, or the built-in static web server.
- To export your configuration, use **System Backup & Restore** under **System > Settings**. The admin password is changed under **System > Admin Account**.

## High availability (optional)

Two (up to four) Waymark nodes on the same network share a **floating IP**. keepalived gives it to the healthy node with the highest priority; the others are standby nodes. Point your DNS records at the floating IP.

**What you need**
- Two Linux machines on the same VLAN, each installed as above and running **the same Waymark version**.
- A free IP address in that subnet for the floating IP, and a VRRP router ID (1-255) that nothing else on the VLAN uses (including pfSense CARP).
- keepalived on each node: `sudo apt install keepalived`.
- Between the nodes: IP protocol 112 (VRRP), and TCP port 9280 for configuration sync (configurable).

**1. Install the HA integration on each node.** It's built into the binary. Write it out, review it, and run it as root:

```bash
/opt/waymark/waymark -ha-export-installer /tmp/waymark-ha
less /tmp/waymark-ha/install.sh /tmp/waymark-ha/waymark-ha-apply
sudo bash /tmp/waymark-ha/install.sh
```

The installer adds:
- a root-owned helper, `/usr/local/sbin/waymark-ha-apply`;
- two small scripts that keepalived runs as the `waymark` user;
- a systemd path unit that applies new settings when Waymark saves them.

Waymark itself can only write to its own folder, `/var/lib/waymark/ha`. Because the service above is sandboxed, the installer adds a drop-in that allows this, so **restart Waymark** when it asks. If Waymark runs as another user or unit, set `WAYMARK_USER` or `WAYMARK_UNIT`.

**2. Configure the cluster on the first node** under **System > High Availability**:
- Turn on **Enable high availability**. Under **Floating IPs**, enter the address and prefix length (more can be added with **Add floating IP**; they all move together, and the node addresses must be in the first one's subnet). Enter a **Router ID**, and optionally a VRRP password.
- Under **Configuration sync**, turn on copying to the standby nodes and click **Generate** for the cluster key.
- Add both nodes: a name, the node's own address, its network interface (e.g. `ens18`) and a priority. The node with the higher priority is active when both are healthy.
- Click **Save and apply**. The node becomes **Active** and holds the floating IP; the badge next to the logo shows this.

**3. Join the second node.** On the first node, click **Copy settings**. On the second node, click **Paste settings**, then **Save and apply**. Within about 20 seconds the second node copies the first node's whole configuration (including admin accounts and certificates) and restarts once to load it. Both nodes then appear under **Cluster**, and the second one shows **Standby** and **Read-only**.

**How it behaves**
- Make all changes on the active node. Standby nodes refuse changes, apart from their own HA settings (so sync can be paused there), and copy the active node's configuration within about 20 seconds of each change.
- If the active node fails, the standby takes over the floating IP. By default the floating IP doesn't move back when the other node recovers; it stays until the new active node fails. You can change this in the HA settings.
- After a failover, make changes on the new active node. They are copied to the old one when it returns as standby.
- **Make active** (on the HA page's cluster table) moves the floating IPs to a healthy standby. The active node reports itself unhealthy for a few seconds so keepalived hands over, then becomes the standby. It needs configuration sync on, and can be started from either node. With "prefer the higher-priority node" on, a higher-priority node takes the floating IPs back about 30 seconds later.
- Only the active node renews certificates automatically.
- Not synced (kept per node): the host UUID (`sys.uuid`), statistics, log files, traffic captures, the Geo-IP database, static web server files and live SSO sessions.
- HTTP proxying listens on all addresses, so every floating IP works on whichever node holds it. A Layer 4 proxy rule that listens on one specific floating IP can only start on the node holding that address, unless every node has `net.ipv4.ip_nonlocal_bind=1` (`echo 'net.ipv4.ip_nonlocal_bind=1' | sudo tee /etc/sysctl.d/90-waymark-ha.conf && sudo sysctl --system`). The HA page warns when this applies.
- Logs: `journalctl -u waymark-ha-apply` for applying settings, `journalctl -u keepalived` for VRRP.

## Logs and syslog

Waymark has two logs:
- **System log**: Waymark's own messages, such as startup, settings changes, certificate renewal, high availability and errors. They are also printed to standard output, so `journalctl -u waymark` always has them.
- **Access log**: one line per HTTP request the proxy handles (host, client address, user agent, method, path and status). Syslog messages call it "traffic".

Under **System > Logging**, choose where each log goes: the log file, syslog servers, both, or neither. Both go to the log file by default. Rotation of the log file is set on the same page. Read the log file on **Monitoring > Access Logs** and **System > System Logs**: a table, newest first, with a choice of log file, search, a status or level filter, automatic refresh and a download button.

**Syslog servers.** Click **Add syslog server** (up to 8). For each one, choose:
- the server's IP address or host name and port (default 514, or 6514 for TLS);
- the protocol: UDP, TCP, or TLS (TCP with the server's certificate checked, against the system's CAs or a CA certificate you paste in);
- for TCP and TLS, the framing: newline, or octet counting (RFC 6587; the usual choice for TLS);
- the message format:
  - **RFC 5424**: `<134>1 2026-10-17T13:05:09.123456-07:00 waymark01 waymark 812 traffic - [router:host-http] [origin:app.example.com] ...`
  - **RFC 3164 (BSD)**: `<134>Oct 17 13:05:09 waymark01 waymark[812]: [router:host-http] ...`
  - **JSON with an RFC 5424 header**, or **JSON lines** without a header, for collectors that parse JSON. Traffic messages have the fields `client`, `origin`, `method`, `uri`, `status`, `userAgent`, `upstream` and `class`; system messages have `module`, `message` and `error`. Both have `time`, `host`, `app`, `stream` (`system` or `traffic`) and `severity`. The `upstream` and `stream` field names are kept as they are, so existing collector parsing keeps working; `upstream` is the destination the request went to.
- the facility (`local0` by default), and which logs to send (system, traffic or both).

The message ID (RFC 5424) is the log's name (`system` or `traffic`). The severity is informational (6), or error (3) for system messages that report an error. **Send test message** checks a server before you save; for UDP it can only confirm that the message was sent. Each server shows whether it is connected, how many messages were sent and how many were dropped.

Each server has its own queue, so a slow or unreachable server never slows the proxy: up to 4,096 messages wait while Waymark reconnects (retrying every 1 to 30 seconds), and messages beyond that are dropped and counted. With high availability and configuration sync on, these settings are copied to the standby nodes, and each node sends with its own host name.

## Web application firewall

**Access > Firewall (WAF)** inspects requests to proxy rules with [Coraza](https://coraza.io) and the [OWASP Core Rule Set](https://coreruleset.org) (CRS), built into the binary. Each rule that matches a request adds to its anomaly score; a request whose score reaches the threshold is an attack.

- **Turning it on:** the switch on the firewall page turns inspection on for the whole node (off after upgrading). Each proxy rule then has its own mode in its editor (**Firewall (WAF)**), or in the Proxy Rules table on the firewall page: **Off**, **Detect** (log the attack and proxy the request) or **Block** (log it and answer 403 with a page showing the event ID). Existing rules start Off; new rules and the default site use the mode chosen on the firewall page (Detect at first). Virtual directories follow their rule. The admin console rule is not inspected.
- **Per rule:** paranoia level 1 to 4 (default 1; higher levels run more rules and need more exclusions), the anomaly score threshold (default 5, so one critical match is enough) and application exclusions: the CRS plugins for cPanel, DokuWiki, Drupal, Nextcloud, phpBB, phpMyAdmin, WordPress and XenForo, which turn off rules known to misfire on them.
- **What is inspected:** the request line, headers and, for form, JSON and XML requests, the first 128 KB of the body. File uploads, WebSocket traffic and responses are not inspected. Requests an ACL refuses are not inspected.
- **Events:** the firewall page lists each attack with its time, rule, request, client, matched CRS rules and score, with filters, on the node that saw it (up to 10,000 events or 30 days, in `log/waf_events.jsonl`). Values of fields named like passwords, tokens, secrets or sessions, cookies and bearer tokens are masked, matched values are cut to 100 characters, and request bodies are not kept. The Status page's **Firewall (WAF)** panel shows the last 24 hours, with links to the matching events.
- **Exclusions:** **Exclude** on an event's matched rule turns that CRS rule off for one parameter or header under a path (preselected when there is one), for everything under a path, or everywhere, for the proxy rule or for all rules. Exclusions are listed on the firewall page and in the rule editor, and take effect at once.
- **Alerts:** each event is written to the system log (and so to syslog when it is set up there) as `blocked GET app.example.com/search?q=… from 203.0.113.7: 942100 SQL Injection Attack Detected via libinjection (+2 more); score 15/5; event 9f4e3464fc2a`. Repeats from the same client and CRS rule within a minute are summed into one line.
- **Your own block page:** put a `blocked.html` in the `templates` folder of Waymark's web root (default `./www/templates/`). The placeholders `{{host}}`, `{{event}}` and `{{time}}` are filled in.
- **HA:** the firewall settings, global exclusions and each rule's settings are copied to the standby nodes. Events stay on each node.

Start with Detect, watch the events for false positives and exclude them, then switch to Block.

## Traffic capture

**Monitoring > Traffic Capture** records the traffic passing through Waymark on this node and saves it as a pcapng file to open in Wireshark.

- **What:** HTTP proxy rules, Layer 4 proxy rules, or both. Narrow it to some HTTP rules or host names, some Layer 4 rules, and some client addresses or ranges.
- **Which side:** client to Waymark, Waymark to the destination, or both. With both, each HTTP request appears twice: as the client sent it and as Waymark forwarded it.
- **Limits:** every capture stops after a time limit (up to 60 minutes) and a size limit (up to 1 GB). HTTP bodies are kept up to a limit per request (1 MB by default).
- **Decrypted HTTPS:** Waymark terminates TLS, so it records the plaintext. Each HTTP request and its response is shown as an HTTP/1.1 conversation on port 80, so Wireshark decodes it, even when the client used HTTP/2 or HTTP/3. The first packet of each conversation has a comment with the real addresses and ports (filter `frame.comment`).
- **Layer 4 proxy rules** are recorded byte for byte on their real ports, for TCP connections and UDP sessions that start while the capture runs.

It is not a packet capture. Waymark builds the packets from what it received and sent, so it needs no extra privileges and can filter by rule, but TCP handshakes, sequence numbers and timing below the application are made up. Use tcpdump for network-level problems such as retransmissions or MTU issues.

Captures contain passwords, cookies, tokens and personal data. **Hide credentials** (on by default) replaces the `Authorization`, `Proxy-Authorization`, `Cookie` and `Set-Cookie` values, but not data in bodies. Files are kept in `captures/` on the node that took them, readable only by Waymark's user, deleted after 24 hours, and never synced or included in backups. Starting, stopping, downloading and deleting a capture are written to the system log. Captures can also be taken on a read-only HA standby, since they don't change configuration.

## Upgrading

Read [CHANGELOG.md](CHANGELOG.md) first: a new major version (such as 2.0.0) lists the steps it needs.

**From the web interface** (2.4.0 and later): **System > About** shows the latest release (Waymark asks GitHub once a day; **Check now** asks again), its release notes and an **Install** button. A pill next to the logo says when an update is available. Install:
1. downloads `waymark_linux_amd64` and its `.sha256` from the GitHub release, over HTTPS, and checks the checksum;
2. runs the new binary with `-version` to check that it starts and is the expected version;
3. keeps the running binary as `waymark.prev` and swaps the new one in;
4. restarts Waymark in place (the page reloads when it is back).

If the new version is started three times without staying up for two minutes (for example, systemd restarting a crashing binary), Waymark puts `waymark.prev` back. **Roll back** swaps the two binaries by hand. This needs the folder holding the binary to be writable by the `waymark` user (it is with the [Install](#install) steps); otherwise the page says so and you update by hand.

**By hand:** download the new binary as in [Install](#install) step 2, then run `sudo systemctl restart waymark`.

**HA cluster** (2.11.0 and later): click **Rolling update to x.y.z** on the HA page (Cluster), or **Rolling update of all nodes** on System > About, on any node. The active node then:
1. checks that every node answers, that it is the only active node, and that every standby is healthy, runs keepalived and is in sync;
2. updates the standby nodes one at a time, lowest priority first; each one installs the release itself (as above) and must come back on the new version, healthy and as a standby, and stay that way for 20 seconds before the next one starts;
3. makes the updated standby with the highest priority active, as **Make active** does;
4. updates itself; it restarts as a standby. With preempt on, it reports itself unhealthy until it runs the new version, so the floating IPs only move back to it afterwards.

The HA page shows each step on every node. It stops at the first problem, and the node that was active is only updated once every other node runs the new version and has taken over; start it again after fixing the problem (nodes that already run the new version are skipped). Nodes only sync while they run the same version, so sync pauses during the update and resumes at the end.

**By hand, node by node** (and to get to 2.11.0, since the node running a rolling update needs 2.11.0): each node in the HA page's cluster table has an **Update** button (a node updates itself when another node asks it to, over the sync connection):
1. Update the standby. Sync pauses; the active node keeps working.
2. Click **Make active** on the updated standby, so the floating IPs move when you choose.
3. Update the old active node, now the standby. Sync resumes when both run the same version.

Updating the active node without switching first also works: its restart moves the floating IPs to the standby.

When a release changes the HA integration (the changelog says so, and the HA page's **Services** row shows "HA helper is from another Waymark version"), also run the installer again on each node after upgrading it: `/opt/waymark/waymark -ha-export-installer /tmp/waymark-ha && sudo bash /tmp/waymark-ha/install.sh`.

## Building from source

Requires Go 1.26.9 or later (an older Go 1.26 downloads it automatically unless `GOTOOLCHAIN=local` is set).

```bash
git clone https://github.com/rtadams89/waymark-proxy.git
cd waymark-proxy/src
CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o waymark .
./waymark -version
```

`make` in `src/` cross-compiles for other platforms (Linux on ARM and others, Windows, FreeBSD, macOS). Only `linux/amd64` is tested.

The logo files are generated by `branding/build_logos.py` (see the comment at its top).

## Where your data lives

Waymark keeps everything in its working directory (`/opt/waymark` above):

| Path | Contents |
|---|---|
| `conf/` | Proxy rules (`proxy/`, readable only by Waymark's user), certificates and keys, log settings (`log_conf.json`, `log_outputs.json`) and other configuration files, including the settings files below |
| `conf/acl/` | ACLs (one file each) and their objects (`objects.json`) |
| `conf/listener.json` | Listening port, TLS, HTTP/2, QUIC, timeouts, port 80 and development mode |
| `conf/system.json` | Geo-IP lookups on or off, asset cache memory limit |
| `conf/acme_renewals.json` | Each ACME certificate's last renewal attempt and the CA's renewal window (each node keeps its own) |
| `conf/acme_prefs.json`, `conf/redirect_options.json`, `conf/webserv.json`, `conf/ui.json` | Preferred certificate authority, redirect matching options, static web server and WebDAV (readable only by Waymark's user), status page panels |
| `conf/admin_console.json` | This machine's address and DNS name for the admin console rule when HA is off (each node keeps its own) |
| `conf/waf.json` | Web application firewall switch, mode of new rules and exclusions for all rules (each rule's firewall settings are in its proxy rule file) |
| `conf/ha.json` | HA cluster settings, including the cluster key (readable only by Waymark's user) |
| `conf/sso/` | SSO settings: `oauth2.json` (readable only by Waymark's user), `forward.json`, and Waymark Auth's `options.json`, group policies and branding in `zorxauth/` |
| `sys.db` | Secrets and accounts (admin accounts, Waymark Auth users and passkeys, ACME accounts and EAB credentials, DNS credentials, the sticky session key), the certificate key type, and per-node state (statistics, counters, sessions) |
| `sys.uuid` | This host's ID, created on first start (sent to destinations in `X-Forwarded-Server`; each node has its own) |
| `log/` | The log file (`waymark_<year>-<month>.log`) and rotated copies |
| `waymark.prev` | The binary that ran before the last update or roll back (for **Roll back**) |
| `.update-state.json` | The last update or roll back and its outcome |
| `.rolling-update.json` | The last rolling update of an HA cluster and its steps (on the node that ran it) |
| `www/` | Static web server files and custom error page templates |
| `log/waf_events.jsonl` | Web application firewall events of this node (readable only by Waymark's user) |
| `captures/` | Traffic capture files (readable only by Waymark's user, deleted after 24 hours) |

Back up `conf/` and `sys.db`, or use **System Backup & Restore** under **System > Settings**. HA nodes also have `/var/lib/waymark/ha` (the keepalived settings, role and sync state); it is recreated from the configuration if lost.

## License and credits

Waymark Proxy is free software under the [GNU Affero General Public License v3.0](LICENSE). It is based on [Zoraxy](https://github.com/tobychui/zoraxy) by [tobychui](https://github.com/tobychui) and contributors, but is a separate project: it isn't affiliated with or endorsed by Zoraxy, and Waymark issues belong [here](https://github.com/rtadams89/waymark-proxy/issues). Copyright © 2021-2026 tobychui and the Zoraxy contributors; changes and additions © 2026 Ryan Adams. It comes with no warranty. If you run a modified version that other people use over a network, the AGPL requires you to offer them its source code.

The wordmark uses [Inter](https://rsms.me/inter/) (SIL Open Font License). The web application firewall uses [Coraza](https://github.com/corazawaf/coraza), the [OWASP Core Rule Set](https://github.com/coreruleset/coreruleset) and its application exclusion plugins (`src/mod/waf/crsplugins/`), all under the Apache License 2.0.
