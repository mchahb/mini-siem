# Mini-SIEM

Lightweight detection agent for a Linux server (systemd + auditd). It reads authentication
logs and kernel audit events, spots security events and sends grouped alerts to Discord.

- **Detection**: SSH logins and failures, commands typed by a human, dangerous commands and
  reverse shells (immediate alert with mention), changes to sensitive files (SSH keys, sudoers,
  shadow, firewall, systemd units, apt hooks), security services being stopped.
- **Tamper resistance**: auditd self-check, alert when auditing goes silent, external dead man's
  switch (healthchecks.io), alert when the agent stops.
- **Low noise**: SSH failures aggregated per IP, typed commands sent as a digest, automation (CI)
  sessions filtered out.
- **Simple**: one Python script with no external dependency, a hardened systemd service
  (`NoNewPrivileges`, `ProtectSystem=strict`).

Contents: [Installation](#installation) · [What is monitored](#what-is-monitored) ·
[Testing detection](#testing-detection) · [Coverage](#what-is-covered-and-what-is-not)

## Tamper resistance

| Attempt | Detection |
|---|---|
| `systemctl stop/kill siem-agent`, crash | stop message (sent with `curl`, independent of Python) **with the cause**: requested stop / killed by signal / crash |
| `systemctl disable` / `mask` | "systemd unit modified" alert (recursive watch on `/etc/systemd/system`) |
| `auditctl -D`, `auditctl -e 0`, `systemctl stop auditd` | **immediate** alert (`CONFIG_CHANGE` / `DAEMON_END` lines) + **self-check** every 60 s (auditd running, auditing enabled, execve rule present, rule count) |
| auditd no longer writing / broken reader | self-check: no audit event for `AUDIT_STALE_SECONDS` (300 s) |
| agent frozen, server down, network cut | **heartbeat** `HEARTBEAT_DISCORD_URL`: one message (second channel) edited every 5 min, "last signal X min ago" computed by Discord, so silence is visible at a glance; switches to 🛑 as soon as the agent stops. Automatic alert on absence: optional via `HEARTBEAT_URL` (healthchecks.io) or an external scheduled job |

**Gaps**: the timestamp of the last successful heartbeat is persisted (`heartbeat_last`). On the
next heartbeat (or on restart), a silence longer than 2 intervals + 1 min (`HEARTBEAT_GAP_SECONDS`)
is reported on the main channel with its duration and likely cause: server rebooted (⚠️, from
`/proc/uptime`), agent stopped (⚠️), otherwise agent frozen / network or Discord down (🚨). A
failed send does not move the timestamp forward: the gap is reported once, when the network is
back. The last gap stays visible in the heartbeat message.

Degraded monitoring: one critical alert, a reminder every hour, then "restored".
After `generate-audit-rules.sh`, the agent is restarted (new reference rule count).

## Dangerous commands (immediate alert + mention)

Detected on every `execve` (with or without a terminal, including inside a container), by category:

| Category | Examples |
|---|---|
| Reverse shell / remote execution | `bash -i >& /dev/tcp`, `nc -e`, `curl … \| sh`, `base64 -d \| sh` |
| Data destruction | recursive deletion of `/` or a system directory, `dd of=/dev/vda`, `mkfs`, `wipefs` |
| Disabling security | `ufw disable/reset`, `iptables -F`, `nft flush`, `systemctl stop/disable/mask` auditd, siem-agent, ufw, ssh, tailscaled…, `auditctl -D / -e 0`, `tailscale funnel/down` |
| Covering tracks | deleting or emptying shell history or `/var/log`, `journalctl --vacuum` |
| Accounts and privileges | `useradd`, `userdel`, `usermod -aG sudo…`, `passwd`, `chpasswd`, `visudo`, setuid, `chattr +i` |
| Offensive tools / mining | `nmap`, `masscan`, `hydra`, `sqlmap`, `xmrig`, `stratum+tcp` |
| Executable in a temp directory | running from `/tmp`, `/dev/shm`, `/var/tmp`; `chmod +x` or downloads into these directories |

`sudo X` followed by `X` = a single alert (15 s window). Tested against 40 dangerous commands and 36
legitimate server commands (cleaning `/tmp/…`, `systemctl restart`, `ufw status`, `tailscale serve`…).
Limitation: shell builtins (`history -c`, `unset HISTFILE`, `>` redirections) do not call `execve`
and escape this detection (file watches cover the sensitive files).

## Mentions (@everyone)

The most severe alerts carry the `MENTION` (default `@everyone`): suspicious command, changes to
passwd/shadow/sudoers/authorized_keys/`/root/.ssh`/sshd/UFW/`/etc/profile.d`/deployment anchor/
cosign/credstore, auditing neutralised, degraded monitoring, unexplained gap, agent **killed or
crashed** (a requested stop carries none). Never on Quadlet files or systemd units, which change
on every CI deployment. `allowed_mentions` is always explicit: attacker-controlled text (a typed
command containing `@everyone`) cannot notify anyone.

## What is monitored

- **Successful SSH logins** (user, IP, method) and sessions opened/closed.
- **Failed SSH logins**, aggregated per IP over a sliding window (no flood during a brute force).
- **sudo commands**.
- **Reverse shells / suspicious commands** (`bash -i >&`, `/dev/tcp/`, `nc -e`, `socat exec`,
  `python -c socket...`, execution from `/tmp`, `curl | sh`, etc.) via auditd: immediate alert
  (critical severity).
- **Every interactively typed command** (in a real SSH/tty terminal) is captured, but sent to
  Discord as a **per-session digest** every `TYPED_CMD_DIGEST_SECONDS` (20 s by default) rather
  than one alert per command; see "Noise reduction" below. It relies on the `tty` field of the
  auditd log (kernel event, no polling).
- **Changes to sensitive files**: `/etc/passwd`, `/etc/shadow`, `/etc/sudoers`, crontabs,
  sshd/UFW/cloudflared config, systemd units, **`authorized_keys`** and **Quadlet files** of each
  site (see "Supported deployment setups" below).
- Commands run **without a tty** (cron, services, system scripts) are only logged locally in
  `/var/log/siem-agent/events.log` (rotated automatically) to keep Discord quiet; they are not
  "typed" commands.

## Root-cause fixes (not just noise)

Digging into "is this optimised?" surfaced three real (not cosmetic) problems, now fixed:

1. **Broken attribution for containerised processes.** `auditd` fills `auid` (login user) with
   the sentinel `4294967295` ("unset") for any process without a login session, **so every
   process inside a Quadlet container**. The code did `auid or uid`, and since the sentinel is a
   non-empty string it was shown as is instead of falling back to `uid`. Before the fix, an alert
   from a compromised container showed `uid=4294967295` instead of the real user. Fixed
   (`effective_uid()`).
2. **Possible evasion through auditd's hex encoding.** `auditd` encodes an `execve` argument in
   hexadecimal (without quotes) as soon as it contains a non-printable character, instead of
   writing it quoted. The original parser did not decode this case: an attacker slipping a control
   character into a reverse shell command would have made it appear as raw hex, **silently
   bypassing** every detection regex (which match ASCII text). Fixed (`decode_execve_args()`), by
   checking on the raw line whether the argument was quoted.
3. **Unreadable UIDs for alerts coming from containers.** With rootless Podman, a process *inside*
   a container has a remapped UID (user namespace, `/etc/subuid` range of the owning `app-SITE`)
   that matches no `/etc/passwd` account. A plain `pwd.getpwuid()` lookup would therefore fail to
   say "this is the blog site". `resolve_uid_name()` checks `/etc/passwd` **and** the
   `/etc/subuid` ranges to attribute the alert to the right site even from inside a container.

## Noise reduction

Two mechanisms limit the number of Discord messages without losing information (everything stays
in `events.log`):

1. **Typed command digest**: instead of one message per command, commands from the same session
   are accumulated and sent as **a single** message every `TYPED_CMD_DIGEST_SECONDS` (20 s by
   default), with consecutive repeats collapsed (`ls (x3)` instead of three lines). **Suspicious**
   commands (reverse shells) and critical events (sensitive files, failed logins) stay immediate
   (`FLUSH_INTERVAL_SECONDS`, 5 s); only "normal" activity is smoothed.
2. **Automation sessions filtered**: SSH sessions of `app-<slug>` users (CI deployments,
   forced-command) no longer send "session opened/closed" alerts to Discord; each CI deployment
   only produced duplicate, useless messages. These sessions never have a tty anyway (so never a
   command digest): if one ever gets a tty, that is an anomaly caught elsewhere. Prefix
   configurable via `AUTOMATION_USER_PREFIXES` (default `app-`).

## Supported deployment setups

The agent adapts to several common setups:

- **Restricted SSH** (VPN, bastion or allow-list): when SSH is not exposed to the internet, any
  SSH login or failure alert becomes a strong signal.
- **Automated deployment accounts** (forced-command, `no-pty`): with no tty, their sessions are
  never reported as "typed commands"; only human keystrokes surface. Prefix configurable via
  `AUTOMATION_USER_PREFIXES`.
- **Applications behind a reverse proxy or CDN**: the main residual risk is an application RCE
  opening an outbound reverse shell. Pattern detection on `execve` (auditd) covers this scenario,
  even when outbound traffic is not filtered.
- **Rootless containers (Podman / Quadlet)**: the `authorized_keys` and Quadlet files of each
  application user are discovered by `generate-audit-rules.sh`, which generates
  `/etc/audit/rules.d/siem-dynamic.rules`. Run it again after creating a new application user.

## Architecture choices (performance trade-offs)

- `auditd` (kernel level) rather than bash hooks: more reliable (also captures cron, su, scripts),
  no extra fork per typed command.
- A single Python daemon (standard library only, nothing to install) that follows the sources
  with `tail -f` / `journalctl -f` (no active polling).
- Alerts are **grouped** and sent to Discord at most every 5 s, never one HTTP request per event.
- The systemd service is capped: `MemoryMax=100M`, `CPUQuota=15%`.

## Installation

1. Copy this folder to the server (`scp -r mini-siem/ user@server:~/`).
2. On the server:
   ```bash
   cd mini-siem
   sudo bash install.sh
   ```
3. Edit `/etc/siem-agent/config.env` and set `DISCORD_WEBHOOK_URL`.
4. Start the service:
   ```bash
   sudo systemctl enable --now siem-agent
   ```
5. Check:
   ```bash
   sudo journalctl -u siem-agent -f
   ```
   A "SIEM agent started" message should appear in the target Discord channel.

## Testing detection

From an SSH session on the server (in a test/CTF environment, not critical production):

```bash
# Simulates a reverse shell pattern (connects nowhere if the port is not open,
# it only triggers the detection)
bash -c 'echo test > /dev/null; nc -e /bin/sh 127.0.0.1 4444' 2>/dev/null || true
```

A critical alert should appear on Discord within 5 seconds.

## What is covered (and what is not)

Honest answer to "is everything a user can do logged?": no, not *everything*, but most of what
matters for a small server is.

| Category | Covered | How |
|---|---|---|
| SSH login (success/failure) | Yes | `journalctl -t sshd` |
| Session opened/closed (SSH, `su -l`, console) | Yes | `systemd-logind` (generic source, not only SSH) |
| Interactively typed command (tty) | Yes | `auditd` execve + `tty` filter |
| Reverse shell / suspicious exec | Yes (heuristic) | regex patterns on `execve` |
| `sudo` | Yes | `journalctl -t sudo` |
| User switch (`su`) | Yes | caught via `systemd-logind` (session) + the `execve` of `su` itself when typed in a tty |
| Service start (`systemctl start`) | Partial | it is an `execve`, so logged locally; Discord alert only if typed in a tty or if the service launches something suspicious |
| Reading `/etc/shadow` | Yes | the only file whose reads are watched (rare and meaningful) |
| Reading other files (`passwd`, app configs, etc.) | **No** | deliberately excluded: `/etc/passwd`, for example, is read constantly by dozens of system processes and would drown everything else in noise |
| Changes to sensitive files (keys, sudoers, cron, sshd/UFW/cloudflared/systemd configs, Quadlet) | Yes | dedicated `auditd` watches |
| In-process RCE (the compromised process never runs a new command, it just opens a socket) | **No** | a real blind spot: detection relies on `execve`, so an exploit that does everything in memory without spawning a process escapes this SIEM. Catching it needs network auditing (`connect` syscall) or an eBPF tool such as Falco, outside the performance budget chosen here |
| Disabling the monitoring itself (root kills `siem-agent`/`auditd`) | Partial | a last Discord alert is sent when `siem-agent` stops (`ExecStopPost`, independent of the Python process); but if the attacker stops `auditd` first without triggering any suspicious event, nothing surfaces. This is inherent to any local monitoring that is not continuously shipped off-box |

## Other known limitations

- `auditd` captures `execve()` calls, so pure bash builtins (`cd`, `export`, aliases without exec)
  do not show up in the command log. This does not affect reverse shell detection (which always
  calls `execve`), only an exhaustive keystroke log.
- Detection patterns are heuristics (regex). An attacker who heavily obfuscates a command can slip
  through. This is not a full IDS like Wazuh/OSSEC, but a lightweight safety net for a small
  server.
- The service runs as `root` (required to read `audit.log` and the systemd logs of `sshd`), with
  systemd hardening (`ProtectSystem=strict`, `NoNewPrivileges`, etc.) to limit the attack surface.
- `ExecStopPost` fires on **every** stop, including an automatic restart after a crash
  (`Restart=on-failure`): a "stopped then restarted" sequence within seconds is normal for an
  isolated crash, not necessarily a compromise.

## Going further

If needs grow, dedicated tools exist (Wazuh, Falco, OSSEC) with far more rules and a community
keeping signatures up to date, but they are much heavier on resources, which did not fit the
performance constraint of a small server.

### Architecture option: plugging directly into the auditd dispatcher

Today, `audit_tailer()` runs `tail -F /var/log/audit/audit.log`: auditd writes to disk and the
file is read continuously. It works well (near-zero I/O, `tail -F` already uses inotify), but
there is a more direct way: auditd can **dispatch events in real time** to an external program
through `/etc/audit/plugins.d/` (the `audispd-plugins` package allows it), without going through
the disk. That would remove the disk round trip for each event and slightly reduce latency.

Not implemented here because it turns the daemon into two coupled processes (a plugin managed by
auditd plus the main daemon, linked by a socket) for a marginal gain on a small server with a very
low `execve` volume: more moving parts for a benefit that is not justified at this scale. If the
event volume grows significantly one day, it will be worth revisiting.

## Changelog

### 2026-09-29: review before the first installation

Fixes tested on Debian 13 / OpenSSH 10:

- **Invisible SSH**: OpenSSH >= 9.8 logs authentications under `sshd-session` (no longer `sshd`),
  so the agent now follows both identifiers.
- **SSH failures**: with passwords disabled, real failures are `Invalid user`, rejected key
  (`Failed publickey`), `Connection closed by invalid/authenticating user`,
  `maximum authentication attempts`; all are now recognised (not only `Failed password`).
- **New watches**: `/root/.ssh`, apt hooks (`/etc/apt/apt.conf.d`, `sources.list.d`),
  `/etc/profile.d`, `/usr/local/sbin` (vps-monitor deployment anchor), `cosign`,
  `/etc/credstore`, Tailscale config, and user systemd units in `~/.config/systemd/user`.
- **Audit never processed**: the agent waited for the `type=EOE` line to process an event, but
  auditd does not write it to `audit.log`, so no suspicious command, typed command or file change
  was ever reported. An event is now closed on `PROCTITLE` (last line of a syscall) or when the
  next event arrives.
- **Discord sends blocked**: Cloudflare (in front of Discord) rejects Python's default User-Agent
  (`403 error code: 1010`), so every alert was lost. Explicit User-Agent; each successful send is
  logged (`discord: N message(s) sent`).
- **Stop alert never sent**: `stop_notify.sh` wrote the emoji as `\xF0\x9F...` in a bash string,
  producing invalid JSON that was rejected, with the failure hidden by `|| true`. JSON is now
  generated by `python3 json.dumps`, failures are traced through `logger`, and the stop cause is
  included.
- **Noise** (alert fatigue):
  - one change to a watched file = a burst of syscalls (`sed -i`: temp file, rename, chown), now
    grouped into **one** alert per (file type, user) and per `FILE_WATCH_DIGEST_SECONDS` window
    (10 s), with the real files and tools;
  - reads of `/etc/shadow` by `unix_chkpwd` / `sshd-session` (every sudo and login): local log
    only; any other read or write stays critical;
  - "Typed commands": only when the parent is an **interactive shell** (read from /proc);
    commands from scripts, `$(...)` and PAM helpers no longer pollute the digest (they stay in
    `events.log`, and suspicious command detection still applies to them).
- **Installation**: Debian 13 no longer installs `cron`, so `/etc/crontab` and `/var/spool/cron`
  are missing and auditd would have refused those rules. `install.sh` only loads existing paths
  and checks that the `execve` rule is active.
