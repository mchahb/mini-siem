#!/usr/bin/env bash
# Appele par systemd (ExecStopPost) chaque fois que siem-agent.service
# s'arrete, quelle qu'en soit la raison (stop propre, kill, crash).
# Ainsi, meme si quelqu'un desactive la surveillance, une derniere alerte
# part avant que le lien avec Discord ne soit coupe.
#
# Meme format que les alertes de l'agent (embed « SIEM <hote> »). Le JSON est
# fabrique par python3 (json.dumps) : l'ancienne version ecrivait l'emoji en
# « \xF0\x9F... » dans une chaine bash -> JSON invalide, rejete par Discord,
# echec masque par « || true » : l'alerte ne partait jamais.
set -u

CONFIG=/etc/siem-agent/config.env
[ -f "$CONFIG" ] && source "$CONFIG"

[ -n "${DISCORD_WEBHOOK_URL:-}" ] || exit 0

export HOST="${HOSTNAME_LABEL:-$(hostname)}"
# Cause fournie par systemd a ExecStopPost. Arret demande = info ; tue / crash =
# critique avec mention (quelqu'un a peut-etre coupe la surveillance).
case "${SERVICE_RESULT:-?}" in
    success)   CAUSE="arret demande (systemctl stop / restart / reboot)"; PING=0 ;;
    signal)    CAUSE="TUE par un signal (${EXIT_STATUS:-?})"; PING=1 ;;
    core-dump) CAUSE="CRASH (core dump, ${EXIT_STATUS:-?})"; PING=1 ;;
    exit-code) CAUSE="erreur de l'agent (code ${EXIT_STATUS:-?})"; PING=1 ;;
    *)         CAUSE="${SERVICE_RESULT:-inconnue} (${EXIT_CODE:-?}/${EXIT_STATUS:-?})"; PING=1 ;;
esac
export CAUSE PING NOW="$(date +%s)" MENTION="${MENTION-@everyone}"
UA="DiscordBot (https://github.com/mchahb/mini-siem, 1.1)"

# payload <alerte|signal> -> JSON Discord (embed au format des alertes de l'agent)
payload() {
    KIND="$1" python3 - <<'PY'
import json, os, re, time
host, cause, now = os.environ["HOST"], os.environ["CAUSE"], int(os.environ["NOW"])
ping, mention = os.environ["PING"] == "1", os.environ.get("MENTION", "").strip()
if os.environ["KIND"] == "signal":
    print(json.dumps({"content": "**%s** — \U0001F6D1 SIEM ARRETE <t:%d:R> (<t:%d:f>) -- cause : %s" % (host, now, now, cause),
                      "allowed_mentions": {"parse": []}}))
    raise SystemExit
allowed = {"parse": []}
if ping and mention in ("@everyone", "@here"):
    allowed = {"parse": ["everyone"]}
elif ping and (m := re.fullmatch(r"<@&(\d+)>", mention)):
    allowed = {"parse": [], "roles": [m.group(1)]}
elif ping and (m := re.fullmatch(r"<@!?(\d+)>", mention)):
    allowed = {"parse": [], "users": [m.group(1)]}
body = {
    "embeds": [{
        "title": "SIEM %s" % host,
        "color": 0xE74C3C if ping else 0x3498DB,
        "fields": [{
            "name": "\U0001F6D1 SIEM agent arrete",
            "value": "cause : %s\n<t:%d:R> — verifie que c'est voulu (`systemctl status siem-agent`)" % (cause, now),
            "inline": False,
        }],
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)),
    }],
    "allowed_mentions": allowed,
}
if ping and mention:
    body["content"] = "%s \U0001F6A8 alerte critique sur `%s`" % (mention, host)
print(json.dumps(body))
PY
}

send() { # methode url json
    curl -fsS -m 5 -X "$1" -H "Content-Type: application/json" -A "$UA" -d "$3" "$2" >/dev/null 2>&1 \
        || logger -t siem-agent "stop_notify: envoi $1 vers Discord en echec"
}

send POST "$DISCORD_WEBHOOK_URL" "$(payload alerte)"

# Message de signal de vie : passe immediatement en « arrete ».
ID_FILE="${LOCAL_LOG_DIR:-/var/log/siem-agent}/heartbeat_message_id"
if [ -n "${HEARTBEAT_DISCORD_URL:-}" ] && [ -s "$ID_FILE" ]; then
    MSG_ID="$(tr -cd '0-9' < "$ID_FILE")"
    send PATCH "${HEARTBEAT_DISCORD_URL}/messages/${MSG_ID}" "$(payload signal)"
fi
exit 0
