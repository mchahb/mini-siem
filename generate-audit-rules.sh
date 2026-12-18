#!/usr/bin/env bash
# Genere les regles auditd dynamiques (par utilisateur) pour un serveur
# a conteneurs rootless (Podman / Quadlet) :
#   - authorized_keys de chaque utilisateur SSH (admin + app-SITE)
#   - dossier Quadlet de chaque site (~app-SITE/.config/containers/systemd)
#
# A relancer a chaque fois qu'un nouvel utilisateur applicatif est cree
# (idealement en derniere etape du script de provisioning).
set -euo pipefail

OUT=/etc/audit/rules.d/siem-dynamic.rules

if [ "$(id -u)" -ne 0 ]; then
    echo "A executer en root (sudo bash generate-audit-rules.sh)" >&2
    exit 1
fi

{
    echo "# Genere automatiquement par generate-audit-rules.sh -- ne pas editer a la main."
    for home in /home/*; do
        [ -d "$home" ] || continue
        user="$(basename "$home")"

        ak="$home/.ssh/authorized_keys"
        if [ -f "$ak" ]; then
            echo "-w $ak -p wa -k authorized_keys_changes"
        fi

        quadlet_dir="$home/.config/containers/systemd"
        if [ -d "$quadlet_dir" ]; then
            echo "-w $quadlet_dir -p wa -k quadlet_changes"
        fi

        # Unités systemd utilisateur « classiques » (ex. mailer.service) : même
        # pouvoir de persistance qu'un Quadlet, via systemctl --user + linger.
        user_units="$home/.config/systemd/user"
        if [ -d "$user_units" ]; then
            echo "-w $user_units -p wa -k user_unit_changes"
        fi
    done
} > "$OUT"

chmod 0640 "$OUT"
augenrules --load
echo "OK -- $(grep -c '^-w' "$OUT") regle(s) dynamique(s) chargee(s) depuis $OUT"
# L'autocontrole de l'agent compare au nombre de regles vu a son demarrage :
# on le redemarre pour qu'il prenne la nouvelle reference.
systemctl try-restart siem-agent.service 2>/dev/null || true
