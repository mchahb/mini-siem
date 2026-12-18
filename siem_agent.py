#!/usr/bin/env python3
"""
Mini-SIEM VPS -> Discord webhook.

Tail journald (sshd + sudo) et auditd (execve + fichiers sensibles),
detecte les patterns suspects (reverse shells, exec depuis /tmp, etc.),
agrege les echecs de login pour eviter le flood, et pousse des alertes
groupees vers un webhook Discord.

Toutes les commandes executees (via auditd) sont en plus loguees
localement (fichier tournant) meme si elles ne declenchent pas d'alerte,
pour permettre une revue a froid sans spammer Discord.

Stdlib uniquement, pas de dependance a installer.
"""

import json
import logging
import logging.handlers
import os
import pwd
import queue
import re
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from collections import defaultdict

# --------------------------------------------------------------------------
# Config
# --------------------------------------------------------------------------

def load_env(path):
    cfg = {}
    if os.path.isfile(path):
        with open(path, "r") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                cfg[k.strip()] = v.strip().strip('"').strip("'")
    return cfg


CONFIG_PATH = os.environ.get("SIEM_AGENT_CONFIG", "/etc/siem-agent/config.env")
_cfg = load_env(CONFIG_PATH)


def cfg(key, default=None):
    return os.environ.get(key, _cfg.get(key, default))


DISCORD_WEBHOOK_URL = cfg("DISCORD_WEBHOOK_URL", "")
HOSTNAME_LABEL = cfg("HOSTNAME_LABEL") or socket.gethostname()
FLUSH_INTERVAL_SECONDS = float(cfg("FLUSH_INTERVAL_SECONDS", "5"))
FAILED_LOGIN_WINDOW_SECONDS = float(cfg("FAILED_LOGIN_WINDOW_SECONDS", "60"))
TYPED_CMD_DIGEST_SECONDS = float(cfg("TYPED_CMD_DIGEST_SECONDS", "20"))
TYPED_CMD_MAX_PER_DIGEST = int(cfg("TYPED_CMD_MAX_PER_DIGEST", "20"))
# Une modification de fichier genere une rafale d'appels systeme (sed -i : fichier
# temporaire, rename, chown...) : on les regroupe en UNE alerte par fenetre.
FILE_WATCH_DIGEST_SECONDS = float(cfg("FILE_WATCH_DIGEST_SECONDS", "10"))
# Autocontrole : auditd actif, audit active, regles presentes, evenements recus.
SELF_CHECK_SECONDS = float(cfg("SELF_CHECK_SECONDS", "60"))
# Aucun evenement d'audit depuis N s = anomalie (0 = desactive). Sur le VPS, les
# health checks Podman font un execve toutes les 30 s : 300 s de silence = panne.
AUDIT_STALE_SECONDS = float(cfg("AUDIT_STALE_SECONDS", "300"))
SELF_CHECK_REMINDER_SECONDS = float(cfg("SELF_CHECK_REMINDER_SECONDS", "3600"))
# Dead man's switch externe (ex. https://hc-ping.com/<uuid>) : ping toutes les
# HEARTBEAT_SECONDS ; /fail si surveillance degradee. Seul moyen de savoir que
# l'agent est gele, le VPS eteint ou le reseau coupe. Vide = desactive.
HEARTBEAT_URL = cfg("HEARTBEAT_URL", "").strip()
HEARTBEAT_SECONDS = float(cfg("HEARTBEAT_SECONDS", "300"))
# Signal de vie sur un 2e webhook Discord : UN message edite a chaque signal
# (« dernier signal il y a X min », calcule par Discord). Vide = desactive.
HEARTBEAT_DISCORD_URL = cfg("HEARTBEAT_DISCORD_URL", "").strip()
# Prefixe des utilisateurs d'automatisation (convention "app-<slug>"
# pour les deploiements CI forced-command). Leurs sessions
# SSH sont routine et n'apportent rien sur Discord -> loguees en local
# uniquement, pas d'alerte.
AUTOMATION_USER_PREFIXES = tuple(
    p.strip() for p in cfg("AUTOMATION_USER_PREFIXES", "app-").split(",") if p.strip()
)


def is_automation_user(user):
    return user.startswith(AUTOMATION_USER_PREFIXES)
LOCAL_LOG_DIR = cfg("LOCAL_LOG_DIR", "/var/log/siem-agent")
AUDIT_LOG_PATH = cfg("AUDIT_LOG_PATH", "/var/log/audit/audit.log")
USER_AGENT = "DiscordBot (https://github.com/mchahb/mini-siem, 1.1)"

if not DISCORD_WEBHOOK_URL:
    print("ERROR: DISCORD_WEBHOOK_URL not set (see %s)" % CONFIG_PATH, file=sys.stderr)
    sys.exit(1)

os.makedirs(LOCAL_LOG_DIR, exist_ok=True)

# --------------------------------------------------------------------------
# Local forensic log (ALL exec events, no alert needed to write here)
# --------------------------------------------------------------------------

local_logger = logging.getLogger("siem_local")
local_logger.setLevel(logging.INFO)
_handler = logging.handlers.RotatingFileHandler(
    os.path.join(LOCAL_LOG_DIR, "events.log"), maxBytes=10 * 1024 * 1024, backupCount=5
)
_handler.setFormatter(logging.Formatter("%(asctime)s %(message)s"))
local_logger.addHandler(_handler)

app_logger = logging.getLogger("siem_agent")
app_logger.setLevel(logging.INFO)
_stderr_handler = logging.StreamHandler(sys.stderr)
_stderr_handler.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(message)s"))
app_logger.addHandler(_stderr_handler)

# --------------------------------------------------------------------------
# Suspicious command detection
# --------------------------------------------------------------------------

# Commandes dangereuses, par categorie (alerte immediate + mention). Les motifs
# visent l'intention (detruire, desarmer, effacer, elever, attaquer), pas l'usage
# courant : rm -rf /tmp/x, systemctl restart, ufw status, tailscale serve... passent.
_SYS_DIRS = r"(?:/|/\*|/(?:etc|usr|var|home|root|boot|opt|srv|bin|sbin|lib|lib32|lib64|dev|proc|sys)/?\*?)"
_SECURITY_UNITS = r"(?:auditd|siem-agent|ufw|ssh|sshd|tailscaled|apparmor|unattended-upgrades|vps-monitor)(?:\.service)?"
DANGEROUS_RULES = [
    ("Reverse shell / execution distante", [
        r"/dev/tcp/", r"/dev/udp/",
        r"\bnc(\.traditional|\.openbsd)?\b[^;|&]*\s-e\b",
        r"\bncat\b[^;|&]*\s-e\b",
        r"\bmkfifo\b",
        r"\bsocat\b[^;|&]*exec",
        r"python[23]?\s+-c.*(socket|subprocess|pty\.spawn)",
        r"perl\s+-e.*socket",
        r"ruby\s+-r\s*socket",
        r"php\s+-r.*fsockopen",
        r"\b(ba)?sh\s+-i\s*>&",
        r"\bxterm\b.*-display",
        r"(curl|wget)\s+[^|]*\|\s*(sudo\s+)?(ba|z|da)?sh\b",
        r"base64\s+(-d|--decode)[^|]*\|\s*(ba)?sh",
    ]),
    ("Destruction de donnees", [
        r"\brm\s+(?:-\S*[rR]\S*\s+|--recursive\s+|--no-preserve-root\s+|-\S+\s+)+" + _SYS_DIRS + r"(?:\s|$)",
        r"--no-preserve-root",
        r"\bdd\b[^;|&]*\bof=/dev/(?:sd|vd|xvd|nvme|mmcblk|hd|dm-|mapper/)",
        r"\bmkfs(\.\w+)?\b",
        r"\bwipefs\b",
        r"\bshred\b[^;|&]*/dev/",
    ]),
    ("Desactivation de la securite", [
        r"\bufw\s+(--force\s+)?(disable|reset)\b",
        r"\biptables\s+(-F|--flush|-P\s+INPUT\s+ACCEPT)",
        r"\bnft\s+flush\s+ruleset",
        r"\bsystemctl\s+(?:--now\s+)?(?:stop|disable|mask|kill)\s+(?:--now\s+)?" + _SECURITY_UNITS + r"\b",
        r"\bauditctl\s+(-D|-e\s*0)\b",
        r"\bsetenforce\s+0\b",
        r"\btailscale\s+(funnel|down|logout)\b",
        r"\bsshd?\b.*PermitRootLogin\s+yes",
    ]),
    ("Effacement de traces", [
        r"\b(rm|shred|truncate|unlink)\b[^;|&]*(\.bash_history|\.zsh_history|fish_history|\.lesshst|\.viminfo)",
        r"\b(rm|shred|truncate|unlink)\b[^;|&]*/var/log/",
        r"\bjournalctl\b[^;|&]*--vacuum",
        r"\bln\s+-s\S*\s+/dev/null\s+\S*history",
    ]),
    ("Comptes et privileges", [
        r"\b(useradd|adduser|userdel|deluser|chpasswd|visudo)\b",
        r"\busermod\b[^;|&]*-a?G\s*\S*\b(sudo|wheel|adm|ssh-users|systemd-journal|disk|shadow|root)\b",
        r"\bpasswd\b(?!\s+(-S|--status)\b)",
        r"\bchmod\s+(?:-\S+\s+)*(?:[ugoa]*\+[rwx]*s|[2467][0-7]{3})\s",
        r"\bchattr\s+[+-]i\b",
    ]),
    ("Outil offensif / minage", [
        r"\b(nmap|masscan|zmap|hydra|medusa|john|hashcat|sqlmap|nikto|gobuster|ffuf|linpeas|pspy)\b",
        r"\b(xmrig|minerd|cpuminer|xmr-stak|nbminer)\b",
        r"stratum\+(tcp|ssl)://",
    ]),
    ("Executable depose en repertoire temporaire", [
        r"\bchmod\s+(?:-\S+\s+)*(?:\+x|[0-7]*[1357][0-7]{0,2})\s+/(?:tmp|dev/shm|var/tmp)/",
        r"(curl|wget)\b[^;|&]*\s(-o|-O|--output)\s*/(?:tmp|dev/shm|var/tmp)/",
    ]),
]
DANGEROUS_RULES = [(cat, [re.compile(p, re.IGNORECASE) for p in pats]) for cat, pats in DANGEROUS_RULES]

SUSPICIOUS_EXE_PREFIXES = ("/tmp/", "/dev/shm/", "/var/tmp/")

WATCH_KEY_LABELS = {
    "passwd_changes": "Modification de /etc/passwd",
    "shadow_changes": "Acces a /etc/shadow (lecture ou modification)",
    "sudoers_changes": "Modification de /etc/sudoers",
    "cron_changes": "Modification d'une tache cron",
    "sshd_config_changes": "Modification de la config sshd (durcissement)",
    "ufw_changes": "Modification des regles UFW",
    "cloudflared_changes": "Modification de la config cloudflared (ingress)",
    "systemd_unit_changes": "Modification d'une unite systemd (/etc/systemd/system)",
    "authorized_keys_changes": "Modification d'un authorized_keys (cle SSH)",
    "quadlet_changes": "Modification d'un fichier Quadlet (conteneur)",
    "user_unit_changes": "Modification d'une unite systemd utilisateur (~/.config/systemd/user)",
    "root_ssh_changes": "Modification de /root/.ssh (acces root)",
    "apt_hook_changes": "Modification de la config apt (hooks executes en root)",
    "profile_changes": "Modification de /etc/profile.d (execute a chaque login)",
    "deploy_anchor_changes": "Modification de /usr/local/sbin (ancre de deploiement)",
    "cosign_changes": "Modification du binaire cosign (verification des deploiements)",
    "credstore_changes": "Modification de /etc/credstore (secrets systemd)",
    "tailscale_changes": "Modification de la config Tailscale",
}

AUDIT_CONFIG_LABEL = "Configuration de l'audit modifiee (regles / activation)"
AUDIT_DAEMON_LABEL = "Demon auditd arrete (redemarrage ? l'autocontrole alertera s'il reste arrete)"

# Modifications qui declenchent la mention (@everyone) : acces, comptes, cles, pare-feu,
# chaine de confiance et neutralisation de l'audit. PAS les Quadlet / unites systemd,
# modifies a chaque deploiement CI (on garderait sinon une mention a chaque git push).
PING_LABELS = {WATCH_KEY_LABELS[k] for k in (
    "passwd_changes", "shadow_changes", "sudoers_changes", "authorized_keys_changes",
    "root_ssh_changes", "sshd_config_changes", "ufw_changes", "profile_changes",
    "deploy_anchor_changes", "cosign_changes", "credstore_changes",
)} | {AUDIT_CONFIG_LABEL}  # AUDIT_DAEMON_LABEL exclu : un simple redemarrage (needrestart)
# arrete puis relance auditd ; s'il reste arrete, l'autocontrole (60 s) mentionne.



def classify_exec(cmdline, exe):
    """(dangereuse, raison) ; raison = « categorie : motif »."""
    if exe and exe.startswith(SUSPICIOUS_EXE_PREFIXES):
        return True, "Executable depose en repertoire temporaire : execution de %s" % exe
    for category, pats in DANGEROUS_RULES:
        for pat in pats:
            if pat.search(cmdline or ""):
                return True, "%s : %s" % (category, pat.pattern)
    return False, None


RE_WRAPPERS = re.compile(r"^(?:(?:sudo|doas|runuser|nohup|env|time|nice|ionice|timeout)\b(?:\s+-\S+(?:\s+\S+)?)*\s+|\S+=\S+\s+)+")


def normalize_cmd(cmd):
    """« sudo -u x systemctl stop ufw » et « systemctl stop ufw » -> meme cle (anti-doublon)."""
    return RE_WRAPPERS.sub("", (cmd or "").strip())


# Lecteurs legitimes de /etc/shadow (verification de mot de passe / expiration de
# compte a chaque sudo et connexion SSH) : lecture journalisee localement, pas
# d'alerte. Toute autre lecture ou ecriture (passwd, usermod, cat...) reste critique.
SHADOW_TRUSTED_READERS = {
    "/usr/sbin/unix_chkpwd",
    "/usr/lib/openssh/sshd-session",
    "/usr/lib/openssh/sshd-auth",
    "/usr/sbin/sshd",
}

INTERACTIVE_SHELLS = {"bash", "sh", "dash", "zsh", "fish", "ksh"}


def read_proc_cmdline(pid):
    try:
        with open("/proc/%s/cmdline" % pid, "rb") as f:
            return [a.decode("utf-8", "replace") for a in f.read().split(b"\0") if a]
    except (OSError, ValueError):
        return None


def is_interactive_shell(argv):
    """bash / -bash / zsh -l : oui. bash -c ..., bash script.sh : non."""
    if not argv:
        return False
    if os.path.basename(argv[0]).lstrip("-") not in INTERACTIVE_SHELLS:
        return False
    return all(a != "-c" and a.startswith("-") for a in argv[1:])


# Remplacable dans les tests.
proc_cmdline_reader = read_proc_cmdline


def typed_by_human(ppid):
    """Une commande n'est « tapee » que si son parent est un shell interactif.
    Les commandes d'un script, d'un $(...) ou d'un helper PAM ne le sont pas
    (elles restent dans events.log et la detection des commandes suspectes
    s'applique quand meme). Parent disparu = sous-shell ephemere -> non."""
    return is_interactive_shell(proc_cmdline_reader(ppid))


RE_SED_TMP = re.compile(r"/sed[A-Za-z0-9]{6}$")


def meaningful_path(p):
    return bool(p) and p != "(null)" and not p.endswith("/") and not RE_SED_TMP.search(p)


# --------------------------------------------------------------------------
# Shared state
# --------------------------------------------------------------------------

events_queue = queue.Queue()
alert_buffer = []
alert_lock = threading.Lock()

failed_logins = defaultdict(lambda: {"count": 0, "users": set(), "first": None, "last": None})
failed_logins_lock = threading.Lock()

# session_id -> user, alimente uniquement par l'aggregator_loop (thread unique)
session_users = {}

# (uid, tty) -> liste de commandes tapees depuis le dernier digest.
# Regroupe les commandes tapees en une seule alerte periodique au lieu
# d'une alerte par commande, pour reduire le bruit sur Discord.
typed_cmd_buffer = defaultdict(list)
typed_cmd_lock = threading.Lock()

audit_state = {"last_event": time.time()}

# (label, user) -> rafale de modifications de fichiers en cours de regroupement
file_watch_buffer = {}
recent_dangerous = {}  # (uid, categorie, commande normalisee) -> derniere alerte
file_watch_lock = threading.Lock()

stop_event = threading.Event()


def queue_alert(severity, title, detail, ping=False):
    """severity: 'critical' | 'warning' | 'info'
    ping=True : alerte la plus grave -> mention MENTION (ex. @everyone) dans le message."""
    with alert_lock:
        alert_buffer.append({"severity": severity, "title": title, "detail": detail, "ts": time.time(),
                             "ping": ping})


# --------------------------------------------------------------------------
# journald tailer: sshd + sudo
# --------------------------------------------------------------------------

RE_SSH_ACCEPTED = re.compile(r"Accepted (\w+) for (\S+) from (\S+) port (\d+)")
# Si les mots de passe sont désactivés : les échecs réels sont des clés refusées,
# des utilisateurs inconnus ou des authentifications abandonnées.
RE_SSH_FAILED = re.compile(
    r"(?:Failed \S+ for (?:invalid user )?(?P<u1>\S+)"
    r"|Invalid user (?P<u2>\S*)"
    r"|Connection closed by (?:invalid|authenticating) user (?P<u3>\S+)"
    r"|maximum authentication attempts exceeded for (?:invalid user )?(?P<u4>\S+))"
    r" (?:from )?(?P<ip>[0-9a-fA-F.:]+) port \d+")
RE_SUDO_CMD = re.compile(r"^\s*(\S+)\s*:.*COMMAND=(.*)$")

# systemd-logind: source UNIQUE et generique pour toute ouverture/fermeture
# de session (SSH, `su -l`, console KVM/physique...), contrairement aux
# messages sshd qui ne couvrent que les logins SSH.
RE_LOGIND_OPEN = re.compile(r"New session (\S+) of user (\S+)\.")
RE_LOGIND_CLOSE = re.compile(r"Session (\S+) logged out")


def ssh_sudo_tailer():
    cmd = ["journalctl", "-f", "-n", "0", "-o", "cat",
           # OpenSSH >= 9.8 (Debian 13) journalise les authentifications sous
           # "sshd-session", plus sous "sshd" : les deux sont suivis.
           "-t", "sshd", "-t", "sshd-session", "-t", "sudo", "-t", "systemd-logind"]
    while not stop_event.is_set():
        try:
            proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
            for line in iter(proc.stdout.readline, ""):
                if stop_event.is_set():
                    break
                line = line.strip()
                if not line:
                    continue
                handle_journal_line(line)
            proc.wait()
        except Exception as e:
            app_logger.warning("journalctl tailer crashed, restarting in 5s: %s", e)
            time.sleep(5)


def handle_journal_line(line):
    local_logger.info("journal | %s", line)

    m = RE_SSH_ACCEPTED.search(line)
    if m:
        method, user, ip, port = m.groups()
        events_queue.put({"type": "ssh_success", "method": method, "user": user, "ip": ip})
        return

    m = RE_SSH_FAILED.search(line)
    if m:
        user = m.group("u1") or m.group("u2") or m.group("u3") or m.group("u4") or "?"
        events_queue.put({"type": "ssh_failed", "user": user, "ip": m.group("ip")})
        return

    m = RE_LOGIND_OPEN.search(line)
    if m:
        session_id, user = m.groups()
        events_queue.put({"type": "session_open", "user": user, "session_id": session_id})
        return

    m = RE_LOGIND_CLOSE.search(line)
    if m:
        events_queue.put({"type": "session_close", "session_id": m.group(1)})
        return

    m = RE_SUDO_CMD.search(line)
    if m and "COMMAND=" in line:
        user, command = m.groups()
        events_queue.put({"type": "sudo", "user": user, "command": command.strip()})


# --------------------------------------------------------------------------
# auditd tailer: execve + file watches
# --------------------------------------------------------------------------

RE_AUDIT_ID = re.compile(r"audit\((\d+\.\d+:\d+)\)")
RE_TYPE = re.compile(r"^type=(\S+)")
RE_KV = re.compile(r'(\w+)=("[^"]*"|\S+)')


def parse_kv(line):
    return {k: v.strip('"') for k, v in RE_KV.findall(line)}


def decode_execve_args(line, argc):
    """Reconstruit les arguments execve depuis la ligne brute.

    auditd encode un argument en HEX (sans guillemets) des qu'il contient un
    caractere non imprimable ; sinon il l'ecrit tel quel entre guillemets.
    On doit trancher sur la ligne BRUTE (guillemets presents ou non), car
    apres passage par parse_kv() les guillemets sont deja retires et on ne
    peut plus distinguer un texte imprimable de son equivalent hex (un
    attaquant pourrait sinon glisser un caractere de controle dans sa
    commande pour la faire passer en hex et echapper au pattern-matching).
    """
    args = []
    for i in range(argc):
        m = re.search(r'\ba%d=("(?:[^"]*)"|\S+)' % i, line)
        if not m:
            args.append("")
            continue
        raw = m.group(1)
        if raw.startswith('"') and raw.endswith('"'):
            args.append(raw[1:-1])
        elif re.fullmatch(r"[0-9A-Fa-f]+", raw) and len(raw) % 2 == 0:
            try:
                args.append(bytes.fromhex(raw).decode("utf-8", errors="replace"))
            except ValueError:
                args.append(raw)
        else:
            args.append(raw)
    return args


def audit_tailer():
    if not os.path.isfile(AUDIT_LOG_PATH):
        app_logger.warning("audit log %s not found, exec/file-watch monitoring disabled", AUDIT_LOG_PATH)
        return

    cmd = ["tail", "-F", "-n", "0", AUDIT_LOG_PATH]
    records = {}  # audit_id -> accumulated fields

    while not stop_event.is_set():
        try:
            proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
            for line in iter(proc.stdout.readline, ""):
                if stop_event.is_set():
                    break
                line = line.rstrip("\n")
                if not line:
                    continue
                process_audit_line(line, records)
            proc.wait()
        except Exception as e:
            app_logger.warning("audit tailer crashed, restarting in 5s: %s", e)
            time.sleep(5)


def process_audit_line(line, records):
    tmatch = RE_TYPE.match(line)
    idmatch = RE_AUDIT_ID.search(line)
    if not tmatch or not idmatch:
        return
    rtype = tmatch.group(1)
    rid = idmatch.group(1)
    fields = parse_kv(line)
    audit_state["last_event"] = time.time()

    # Neutralisation de la surveillance : auditctl -D / -e 0 / arret d'auditd.
    if rtype == "CONFIG_CHANGE":
        op = fields.get("op", "?")
        detail = "op=%s" % op
        if "audit_enabled" in fields:
            detail += " audit_enabled=%s" % fields["audit_enabled"]
        events_queue.put({"type": "file_watch", "label": AUDIT_CONFIG_LABEL, "uid": effective_uid(fields),
                          "exe": detail, "paths": [fields.get("key", "")] if fields.get("key") not in (None, "(null)") else []})
        return
    if rtype in ("DAEMON_END", "DAEMON_ABORT"):
        events_queue.put({"type": "file_watch", "label": AUDIT_DAEMON_LABEL, "uid": effective_uid(fields),
                          "exe": "%s op=%s" % (rtype, fields.get("op", "?")), "paths": []})
        return

    # auditd n'ecrit PAS le marqueur EOE dans audit.log (il reste interne entre le
    # noyau et le demon) : attendre EOE revenait a ne JAMAIS traiter un evenement.
    # Les lignes d'un meme evenement etant contigues, l'arrivee d'un autre
    # evenement cloture les precedents.
    if rid not in records:
        for pending in list(records):
            finalize_audit_record(records.pop(pending))

    rec = records.setdefault(rid, {"syscall": None, "execve_args": [], "paths": [], "key": None})

    if rtype == "SYSCALL":
        rec["syscall"] = fields
        if fields.get("key") and fields["key"] != "(null)":
            rec["key"] = fields["key"]
    elif rtype == "EXECVE":
        argc = int(fields.get("argc", "0") or "0")
        rec["execve_args"] = decode_execve_args(line, argc)
    elif rtype == "PATH":
        name = fields.get("name")
        if name:
            rec["paths"].append(name)
    # PROCTITLE est la derniere ligne d'un evenement syscall : on le cloture tout de
    # suite (alerte immediate, sans attendre l'evenement suivant). EOE conserve au cas ou.
    if rtype in ("PROCTITLE", "EOE"):
        finalize_audit_record(rec)
        records.pop(rid, None)

    # avoid unbounded growth if EOE never arrives
    if len(records) > 2000:
        oldest = next(iter(records))
        records.pop(oldest, None)


def load_subuid_ranges(path="/etc/subuid"):
    """Parse /etc/subuid: chaque utilisateur Podman rootless (app-SITE) s'y
    voit attribuer une plage d'UID. Un process A L'INTERIEUR d'un conteneur
    apparait au host avec un UID pris dans cette plage (remapping user
    namespace), qui ne correspond a AUCUN compte dans /etc/passwd -- sans
    ca, une alerte issue d'un conteneur compromis resterait un numero brut
    illisible plutot que de designer le site concerne."""
    ranges = []
    try:
        with open(path) as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#") or ":" not in line:
                    continue
                parts = line.split(":")
                if len(parts) != 3:
                    continue
                user, start, count = parts
                try:
                    start, count = int(start), int(count)
                except ValueError:
                    continue
                ranges.append((user, start, start + count))
    except OSError:
        pass
    return ranges


SUBUID_RANGES = load_subuid_ranges()
_uid_name_cache = {}


def resolve_uid_name(uid_str):
    if uid_str in _uid_name_cache:
        return _uid_name_cache[uid_str]
    result = uid_str
    try:
        uid_int = int(uid_str)
    except (TypeError, ValueError):
        _uid_name_cache[uid_str] = result
        return result

    try:
        result = pwd.getpwuid(uid_int).pw_name
    except KeyError:
        for user, start, end in SUBUID_RANGES:
            if start <= uid_int < end:
                result = "%s (conteneur, uid %d)" % (user, uid_int)
                break

    _uid_name_cache[uid_str] = result
    return result


AUID_UNSET_VALUES = ("4294967295", "unset", "-1", "(null)")


def effective_uid(syscall):
    """auid = utilisateur de connexion d'origine, mais vaut le sentinel
    'unset' (4294967295) pour tout process sans session de login -- ce qui
    inclut TOUS les process lances par systemd, donc les conteneurs Quadlet
    (app-SITE). Sans ce fallback explicite, une alerte issue d'un conteneur
    compromis afficherait l'inutile "uid=4294967295" au lieu du vrai
    utilisateur (donc du site) concerne."""
    auid = syscall.get("auid")
    if auid and auid not in AUID_UNSET_VALUES:
        return auid
    return syscall.get("uid", "?")


def finalize_audit_record(rec):
    key = rec.get("key")
    syscall = rec.get("syscall") or {}

    if key == "exec_watch":
        cmdline = " ".join(rec.get("execve_args", []))
        exe = syscall.get("exe", "")
        comm = syscall.get("comm", "")
        uid = effective_uid(syscall)
        tty = syscall.get("tty", "(none)")
        if not cmdline:
            cmdline = comm
        local_logger.info("exec | uid=%s tty=%s exe=%s cmd=%s", uid, tty, exe, cmdline)
        suspicious, reason = classify_exec(cmdline, exe)
        if suspicious:
            events_queue.put({
                "type": "suspicious_exec",
                "uid": uid,
                "exe": exe,
                "cmd": cmdline,
                "reason": reason,
            })
        elif tty and tty != "(none)" and typed_by_human(syscall.get("ppid")):
            # commande tapee interactivement dans un vrai terminal (pas cron/service)
            events_queue.put({
                "type": "typed_command",
                "uid": uid,
                "tty": tty,
                "cmd": cmdline,
            })
    elif key in WATCH_KEY_LABELS:
        uid = effective_uid(syscall)
        exe = syscall.get("exe", "?")
        local_logger.info("watch | key=%s uid=%s exe=%s paths=%s", key, uid, exe, rec.get("paths", []))
        if key == "shadow_changes" and exe in SHADOW_TRUSTED_READERS:
            return
        events_queue.put({
            "type": "file_watch",
            "label": WATCH_KEY_LABELS[key],
            "uid": uid,
            "exe": syscall.get("exe", "?"),
            "paths": rec.get("paths", []),
        })


# --------------------------------------------------------------------------
# Aggregator: consumes events_queue, applies failed-login aggregation,
# writes alert_buffer entries.
# --------------------------------------------------------------------------

def aggregator_loop():
    while not stop_event.is_set():
        try:
            ev = events_queue.get(timeout=1)
        except queue.Empty:
            continue

        t = ev["type"]

        if t == "ssh_failed":
            with failed_logins_lock:
                entry = failed_logins[ev["ip"]]
                entry["count"] += 1
                entry["users"].add(ev["user"])
                now = time.time()
                if entry["first"] is None:
                    entry["first"] = now
                entry["last"] = now
            continue

        if t == "ssh_success":
            queue_alert("warning", "Connexion SSH reussie",
                        "user=`%s` ip=`%s` methode=`%s`" % (ev["user"], ev["ip"], ev["method"]))
        elif t == "session_open":
            session_users[ev["session_id"]] = ev["user"]
            if not is_automation_user(ev["user"]):
                queue_alert("info", "Session ouverte", "user=`%s` (session %s)" % (ev["user"], ev["session_id"]))
        elif t == "session_close":
            user = session_users.pop(ev["session_id"], "?")
            if not is_automation_user(user):
                queue_alert("info", "Session fermee", "user=`%s` (session %s)" % (user, ev["session_id"]))
        elif t == "sudo":
            queue_alert("warning", "Commande sudo", "user=`%s` cmd=`%s`" % (ev["user"], ev["command"]))
        elif t == "suspicious_exec":
            category = ev["reason"].split(" : ", 1)[0]
            key = (ev["uid"], category, normalize_cmd(ev["cmd"]))
            now = time.time()
            if now - recent_dangerous.get(key, 0) < 15:  # sudo X puis X : une seule alerte
                continue
            recent_dangerous[key] = now
            queue_alert("critical", "Commande dangereuse : %s" % category,
                        "user=`%s` exe=`%s`\ncmd=`%s`\nraison: %s" % (
                            resolve_uid_name(ev["uid"]), ev["exe"], ev["cmd"], ev["reason"]), ping=True)
        elif t == "typed_command":
            with typed_cmd_lock:
                buf = typed_cmd_buffer[(ev["uid"], ev["tty"])]
                if len(buf) < TYPED_CMD_MAX_PER_DIGEST:
                    buf.append(ev["cmd"])
                elif len(buf) == TYPED_CMD_MAX_PER_DIGEST:
                    buf.append("... (suite tronquee, voir events.log)")
        elif t == "file_watch":
            with file_watch_lock:
                b = file_watch_buffer.setdefault((ev["label"], resolve_uid_name(ev["uid"])),
                                                 {"count": 0, "exes": set(), "paths": set(), "last": 0})
                b["count"] += 1
                b["exes"].add(ev["exe"])
                b["paths"].update(p for p in ev["paths"] if meaningful_path(p))
                b["last"] = time.time()


def flush_file_watches(now=None, force=False):
    """Emet une alerte par rafale terminee (aucun evenement depuis la fenetre)."""
    now = now or time.time()
    with file_watch_lock:
        done = [k for k, b in file_watch_buffer.items() if force or now - b["last"] >= FILE_WATCH_DIGEST_SECONDS]
        items = [(k, file_watch_buffer.pop(k)) for k in done]
    for (label, user), b in items:
        paths = sorted(b["paths"])
        shown = ", ".join(paths[:10]) + (" (+%d)" % (len(paths) - 10) if len(paths) > 10 else "")
        queue_alert("critical", label, "user=`%s` via=`%s` (%d operation(s))\nfichiers=`%s`" % (
            user, ", ".join(sorted(b["exes"])), b["count"], shown or "(non precises)"),
            ping=label in PING_LABELS)


def run_cmd(args):
    try:
        p = subprocess.run(args, capture_output=True, text=True, timeout=10)
        return p.returncode, p.stdout
    except Exception as e:
        return 1, str(e)


def check_audit_health(expected_rules):
    """Liste des problemes de la chaine d'audit (vide = sain) et nombre de regles."""
    problems = []
    rc, _ = run_cmd(["systemctl", "is-active", "--quiet", "auditd"])
    if rc != 0:
        problems.append("auditd n'est pas actif")
    rc, out = run_cmd(["auditctl", "-s"])
    m = re.search(r"^enabled (\d)", out, re.M)
    if rc != 0 or not m or m.group(1) == "0":
        problems.append("audit desactive dans le noyau (auditctl -e 0 ?)")
    rc, out = run_cmd(["auditctl", "-l"])
    rules = [l for l in out.splitlines() if "-k " in l or "key=" in l]
    if "exec_watch" not in out:
        problems.append("regle execve absente (auditctl -D ?)")
    if expected_rules and len(rules) < expected_rules:
        problems.append("%d regle(s) chargee(s) au lieu de %d" % (len(rules), expected_rules))
    silent = time.time() - audit_state["last_event"]
    if AUDIT_STALE_SECONDS and silent > AUDIT_STALE_SECONDS:
        problems.append("aucun evenement d'audit recu depuis %d min" % (silent // 60))
    return problems, len(rules)


def self_check_loop():
    _, expected = check_audit_health(0)
    app_logger.info("autocontrole : %d regle(s) d'audit de reference", expected)
    degraded_since, last_alert = None, 0
    while not stop_event.wait(SELF_CHECK_SECONDS):
        problems, _ = check_audit_health(expected)
        audit_state["degraded"] = bool(problems)
        audit_state["problems"] = problems
        now = time.time()
        if problems:
            if degraded_since is None or now - last_alert >= SELF_CHECK_REMINDER_SECONDS:
                title = "Surveillance SIEM degradee" if degraded_since is None else "Surveillance SIEM toujours degradee"
                queue_alert("critical", title, "\n".join("- " + p for p in problems), ping=True)
                last_alert = now
            degraded_since = degraded_since or now
        elif degraded_since is not None:
            queue_alert("info", "Surveillance SIEM retablie",
                        "degradee pendant %d min" % ((now - degraded_since) // 60))
            degraded_since = None


RE_DISCORD_WEBHOOK = re.compile(r"^https://(?:discord|discordapp)\.com/api/webhooks/\d+/[\w-]+$")
HEARTBEAT_ID_FILE = os.path.join(LOCAL_LOG_DIR, "heartbeat_message_id")
# Horodatage du dernier signal REUSSI et du dernier trou, persistes pour survivre
# aux redemarrages : c'est ce qui permet de voir un trou apres coup.
HEARTBEAT_LAST_FILE = os.path.join(LOCAL_LOG_DIR, "heartbeat_last")
HEARTBEAT_GAP_FILE = os.path.join(LOCAL_LOG_DIR, "heartbeat_last_gap")
# Au-dela de ce silence, c'est un trou (2 intervalles + 1 min de marge).
HEARTBEAT_GAP_SECONDS = float(cfg("HEARTBEAT_GAP_SECONDS", str(2 * HEARTBEAT_SECONDS + 60)))
AGENT_START = time.time()


def read_float(path):
    try:
        with open(path) as f:
            return float(f.read().split()[0])
    except (OSError, ValueError, IndexError):
        return None


def write_text(path, text):
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        f.write(text)
    os.replace(tmp, path)


def boot_time():
    up = read_float("/proc/uptime")
    return time.time() - up if up is not None else None


def explain_gap(last, now, boot=None, agent_start=None):
    """(gravite, cause) d'un trou entre le dernier signal et maintenant."""
    boot = boot_time() if boot is None else boot
    agent_start = AGENT_START if agent_start is None else agent_start
    if boot and last < boot < now:
        return "warning", "le VPS a redemarre <t:%d:f>" % boot
    if last < agent_start < now:
        return "warning", "l'agent etait arrete (redemarre <t:%d:f>)" % agent_start
    return "critical", ("l'agent tournait mais n'a pas pu signaler : reseau ou Discord coupe, "
                        "ou agent gele")


def check_heartbeat_gap(now=None):
    """Signale un trou depuis le dernier signal reussi (une seule fois par trou)."""
    now = now or time.time()
    last = read_float(HEARTBEAT_LAST_FILE)
    if last is None or now - last <= HEARTBEAT_GAP_SECONDS:
        return None
    severity, cause = explain_gap(last, now)
    minutes = int((now - last) // 60)
    queue_alert(severity, "Trou dans la surveillance (%d min sans signal)" % minutes,
                "aucun signal de <t:%d:f> a <t:%d:f>\ncause probable : %s" % (last, now, cause),
                ping=severity == "critical")
    write_text(HEARTBEAT_GAP_FILE, "%d %d" % (last, now))
    # Pas de mise a jour de HEARTBEAT_LAST_FILE ici : elle n'a lieu qu'apres un envoi
    # reussi. Reseau toujours coupe -> le trou sera re-signale au retour, pas perdu.
    return severity, cause


def discord_request(method, url, payload):
    req = urllib.request.Request(url, data=json.dumps(payload).encode("utf-8"), method=method,
                                 headers={"Content-Type": "application/json", "User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=10) as r:
        body = r.read()
    return json.loads(body) if body else {}


def heartbeat_content(now=None):
    ts = int(now or time.time())
    problems = audit_state.get("problems") or []
    state = ("\U0001F534 surveillance DEGRADEE : " + " ; ".join(problems)) if problems else "\U0001F7E2 SIEM actif, audit OK"
    return ("**%s** \u2014 %s\nDernier signal : <t:%d:R> (<t:%d:f>)\n"
            "_Signal toutes les %d min : au-dela de %d min sans mise a jour, l'agent ou le VPS est arrete._%s"
            % (HOSTNAME_LABEL, state, ts, ts, HEARTBEAT_SECONDS // 60, 2 * HEARTBEAT_SECONDS // 60, last_gap_line()))


def last_gap_line():
    try:
        with open(HEARTBEAT_GAP_FILE) as f:
            start, end = (int(x) for x in f.read().split()[:2])
    except (OSError, ValueError):
        return ""
    return "\nDernier trou : <t:%d:f> \u2192 <t:%d:t> (%d min), <t:%d:R>" % (start, end, (end - start) // 60, end)


def discord_heartbeat_once():
    """Edite le message de signal de vie (le recree s'il a ete supprime)."""
    base = HEARTBEAT_DISCORD_URL
    payload = {"content": heartbeat_content(), "allowed_mentions": {"parse": []}}
    try:
        with open(HEARTBEAT_ID_FILE) as f:
            msg_id = f.read().strip()
    except OSError:
        msg_id = ""
    if msg_id.isdigit():
        try:
            discord_request("PATCH", "%s/messages/%s" % (base, msg_id), payload)
            return "edite"
        except urllib.error.HTTPError as e:
            if e.code != 404:
                raise
    msg = discord_request("POST", base + "?wait=true", payload)
    with open(HEARTBEAT_ID_FILE, "w") as f:
        f.write(str(msg["id"]))
    return "cree"


def discord_heartbeat_tick():
    """Un cycle : detection d'un trou, puis signal ; horodatage mis a jour
    seulement si l'envoi a reussi (une exception laisse l'ancien)."""
    check_heartbeat_gap()
    result = discord_heartbeat_once()
    write_text(HEARTBEAT_LAST_FILE, str(int(time.time())))
    return result


def heartbeat_loop():
    if HEARTBEAT_DISCORD_URL and not RE_DISCORD_WEBHOOK.match(HEARTBEAT_DISCORD_URL):
        app_logger.warning("HEARTBEAT_DISCORD_URL invalide (attendu https://discord.com/api/webhooks/ID/TOKEN)")
    if not HEARTBEAT_URL and not (HEARTBEAT_DISCORD_URL and RE_DISCORD_WEBHOOK.match(HEARTBEAT_DISCORD_URL)):
        return
    while True:
        if HEARTBEAT_DISCORD_URL:
            try:
                app_logger.info("signal de vie discord %s", discord_heartbeat_tick())
            except Exception as e:
                app_logger.warning("signal de vie discord en echec : %s", e)
        if HEARTBEAT_URL:
            url = HEARTBEAT_URL + ("/fail" if audit_state.get("degraded") else "")
            try:
                req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
                with urllib.request.urlopen(req, timeout=10) as r:
                    r.read()
            except Exception as e:
                app_logger.warning("heartbeat en echec : %s", e)
        if stop_event.wait(HEARTBEAT_SECONDS):
            return


def file_watch_flusher():
    while not stop_event.wait(2):
        flush_file_watches()


def dedupe_consecutive(cmds):
    """Collapse les repetitions consecutives ('ls', 'ls', 'ls' -> 'ls (x3)')."""
    out = []
    for cmd in cmds:
        if out and out[-1][0] == cmd:
            out[-1][1] += 1
        else:
            out.append([cmd, 1])
    return ["%s (x%d)" % (c, n) if n > 1 else c for c, n in out]


def typed_cmd_digest_flusher():
    while not stop_event.wait(TYPED_CMD_DIGEST_SECONDS):
        with typed_cmd_lock:
            snapshot = dict(typed_cmd_buffer)
            typed_cmd_buffer.clear()
        for (uid, tty), cmds in snapshot.items():
            if not cmds:
                continue
            lines = dedupe_consecutive(cmds)
            detail = "user=`%s` tty=`%s` (%d commande(s))\n```\n%s\n```" % (
                resolve_uid_name(uid), tty, len(cmds), "\n".join(lines))
            queue_alert("info", "Commandes tapees", detail)


def failed_login_flusher():
    while not stop_event.wait(FAILED_LOGIN_WINDOW_SECONDS):
        with failed_logins_lock:
            snapshot = dict(failed_logins)
            failed_logins.clear()
        for ip, data in snapshot.items():
            if data["count"] <= 0:
                continue
            users = ", ".join(sorted(data["users"]))
            queue_alert(
                "warning" if data["count"] < 10 else "critical",
                "Echecs de login SSH",
                "ip=`%s` tentatives=%d users=`%s` (fenetre %ds)" % (
                    ip, data["count"], users, int(FAILED_LOGIN_WINDOW_SECONDS)),
            )


# --------------------------------------------------------------------------
# Discord sender
# --------------------------------------------------------------------------

SEVERITY_COLOR = {"critical": 0xE74C3C, "warning": 0xF1C40F, "info": 0x3498DB}
SEVERITY_EMOJI = {"critical": "\U0001F6A8", "warning": "⚠️", "info": "ℹ️"}

# Mention ajoutee aux alertes les plus graves : "@everyone", "@here", "<@&ID_ROLE>",
# "<@ID_USER>", ou vide pour desactiver.
MENTION = cfg("MENTION", "@everyone").strip()


def allowed_mentions(ping):
    """Autorise UNIQUEMENT la mention voulue. Sans ca, un texte controle par un
    attaquant (une commande tapee contenant @everyone) pourrait notifier tout le monde."""
    if not ping or not MENTION:
        return {"parse": []}
    if MENTION in ("@everyone", "@here"):
        return {"parse": ["everyone"]}
    m = re.fullmatch(r"<@&(\d+)>", MENTION)
    if m:
        return {"parse": [], "roles": [m.group(1)]}
    m = re.fullmatch(r"<@!?(\d+)>", MENTION)
    if m:
        return {"parse": [], "users": [m.group(1)]}
    return {"parse": []}


def discord_payload(embeds, ping=False):
    payload = {"embeds": embeds, "allowed_mentions": allowed_mentions(ping)}
    if ping and MENTION:
        payload["content"] = "%s \U0001F6A8 alerte critique sur `%s`" % (MENTION, HOSTNAME_LABEL)
    return payload


def send_discord(embeds, ping=False):
    body = json.dumps(discord_payload(embeds, ping)).encode("utf-8")
    req = urllib.request.Request(
        DISCORD_WEBHOOK_URL, data=body, method="POST",
        # Discord est derriere Cloudflare, qui rejette le User-Agent par defaut de
        # Python (403 "error code: 1010") : toutes les alertes etaient perdues.
        headers={"Content-Type": "application/json", "User-Agent": USER_AGENT},
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            resp.read()
        # Trace de chaque envoi reussi : visible dans journalctl / le dashboard vps-monitor.
        app_logger.info("discord: %d message(s) envoye(s)", len(embeds))
    except urllib.error.HTTPError as e:
        app_logger.warning("discord webhook HTTP error %s: %s", e.code, e.read())
    except Exception as e:
        app_logger.warning("discord webhook send failed: %s", e)


def build_embeds(items):
    # group into chunks of up to 10 fields per embed, Discord limits apply
    embeds = []
    for i in range(0, len(items), 10):
        chunk = items[i:i + 10]
        worst = max(chunk, key=lambda x: {"critical": 2, "warning": 1, "info": 0}[x["severity"]])
        fields = []
        for it in chunk:
            fields.append({
                "name": "%s %s" % (SEVERITY_EMOJI[it["severity"]], it["title"]),
                "value": it["detail"][:1000] or "-",
                "inline": False,
            })
        embeds.append({
            "title": "SIEM %s" % HOSTNAME_LABEL,
            "color": SEVERITY_COLOR[worst["severity"]],
            "fields": fields,
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        })
    return embeds


def discord_flusher():
    while not stop_event.wait(FLUSH_INTERVAL_SECONDS):
        with alert_lock:
            items = alert_buffer[:]
            alert_buffer.clear()
        if not items:
            continue
        for embeds_chunk_start in range(0, len(items), 10):
            chunk = items[embeds_chunk_start:embeds_chunk_start + 10]
            embeds = build_embeds(chunk)
            if embeds:
                send_discord(embeds, ping=any(it.get("ping") for it in chunk))


# --------------------------------------------------------------------------
# Main
# --------------------------------------------------------------------------

def main():
    app_logger.info("siem-agent starting, host=%s", HOSTNAME_LABEL)

    threads = [
        threading.Thread(target=ssh_sudo_tailer, name="ssh_sudo_tailer", daemon=True),
        threading.Thread(target=audit_tailer, name="audit_tailer", daemon=True),
        threading.Thread(target=aggregator_loop, name="aggregator", daemon=True),
        threading.Thread(target=failed_login_flusher, name="failed_login_flusher", daemon=True),
        threading.Thread(target=typed_cmd_digest_flusher, name="typed_cmd_digest_flusher", daemon=True),
        threading.Thread(target=file_watch_flusher, name="file_watch_flusher", daemon=True),
        threading.Thread(target=self_check_loop, name="self_check", daemon=True),
        threading.Thread(target=discord_flusher, name="discord_flusher", daemon=True),
    ]
    for t in threads:
        t.start()
    # hors liste surveillee : sans HEARTBEAT_URL il se termine tout de suite
    threading.Thread(target=heartbeat_loop, name="heartbeat", daemon=True).start()

    queue_alert("info", "SIEM agent demarre", "host=`%s`" % HOSTNAME_LABEL)

    try:
        while True:
            time.sleep(1)
            if not all(t.is_alive() for t in threads):
                app_logger.error("a worker thread died, exiting for systemd restart")
                sys.exit(1)
    except KeyboardInterrupt:
        pass
    finally:
        stop_event.set()


if __name__ == "__main__":
    main()
