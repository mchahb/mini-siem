#!/usr/bin/env bash
# Installe le mini-SIEM (auditd + siem_agent.py) sur le VPS.
# A executer en root: sudo bash install.sh
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [ "$(id -u)" -ne 0 ]; then
    echo "Ce script doit etre execute en root (sudo bash install.sh)" >&2
    exit 1
fi

echo "==> Installation d'auditd"
if command -v apt-get >/dev/null 2>&1; then
    apt-get update -qq
    apt-get install -y auditd audispd-plugins python3 curl
elif command -v dnf >/dev/null 2>&1; then
    dnf install -y audit python3 curl
elif command -v yum >/dev/null 2>&1; then
    yum install -y audit python3 curl
else
    echo "Gestionnaire de paquets non reconnu, installe auditd et python3 manuellement." >&2
    exit 1
fi

systemctl enable --now auditd

echo "==> Regles auditd (statiques)"
# auditd refuse une surveillance sur un chemin inexistant et peut alors abandonner
# les regles suivantes (dont execve). Debian 13 n'installe plus cron : /etc/crontab
# et /var/spool/cron n'existent pas. On ne garde donc que les chemins presents.
install -d -m 0700 -o root -g root /root/.ssh
skipped=0
while IFS= read -r line; do
    if [[ "$line" =~ ^-w[[:space:]]+([^[:space:]]+) ]] && [[ ! -e "${BASH_REMATCH[1]}" ]]; then
        echo "# ignore (chemin absent a l'installation) : $line"
        echo "    -> surveillance ignoree, chemin absent : ${BASH_REMATCH[1]}" >&2
        skipped=$((skipped + 1))
    else
        echo "$line"
    fi
done < "$SCRIPT_DIR/siem.rules" > /etc/audit/rules.d/siem.rules
chmod 0640 /etc/audit/rules.d/siem.rules
augenrules --load
systemctl restart auditd
echo "    $(auditctl -l | grep -c -- '-k ') regle(s) actives (${skipped} ignoree(s))"
auditctl -l | grep -q 'exec_watch' || { echo "!! la regle execve n'est pas chargee" >&2; exit 1; }

echo "==> Regles auditd (dynamiques: authorized_keys + Quadlet par site)"
install -m 0755 "$SCRIPT_DIR/generate-audit-rules.sh" /usr/local/sbin/generate-audit-rules.sh
/usr/local/sbin/generate-audit-rules.sh

echo "==> Deploiement de l'agent"
mkdir -p /opt/siem-agent
install -m 0755 "$SCRIPT_DIR/siem_agent.py" /opt/siem-agent/siem_agent.py
install -m 0755 "$SCRIPT_DIR/stop_notify.sh" /opt/siem-agent/stop_notify.sh

mkdir -p /etc/siem-agent
if [ ! -f /etc/siem-agent/config.env ]; then
    install -m 0600 "$SCRIPT_DIR/config.env.example" /etc/siem-agent/config.env
    echo "    -> /etc/siem-agent/config.env cree. EDITE-LE pour renseigner DISCORD_WEBHOOK_URL avant de demarrer le service."
else
    echo "    -> /etc/siem-agent/config.env existe deja, non modifie."
fi
chmod 600 /etc/siem-agent/config.env
chown root:root /etc/siem-agent/config.env

mkdir -p /var/log/siem-agent

echo "==> Logrotate"
cat > /etc/logrotate.d/siem-agent <<'EOF'
/var/log/siem-agent/*.log {
    weekly
    rotate 4
    compress
    missingok
    notifempty
}
EOF

echo "==> Service systemd"
install -m 0644 "$SCRIPT_DIR/siem-agent.service" /etc/systemd/system/siem-agent.service
systemctl daemon-reload

echo
echo "Installation terminee."
echo "1) Edite /etc/siem-agent/config.env et renseigne DISCORD_WEBHOOK_URL"
echo "2) Demarre le service:  systemctl enable --now siem-agent"
echo "3) Verifie les logs:    journalctl -u siem-agent -f"
echo "4) A chaque nouvel utilisateur applicatif :"
echo "   sudo /usr/local/sbin/generate-audit-rules.sh   (recree les watches authorized_keys/Quadlet)"
