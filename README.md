# Mini-SIEM

Agent de détection léger pour un serveur Linux (systemd + auditd). Il lit les journaux
d'authentification et l'audit noyau, repère les événements de sécurité et envoie des
alertes groupées sur Discord.

- **Détection** : connexions et échecs SSH, commandes tapées par un humain, commandes
  dangereuses et reverse shells (alerte immédiate avec mention), modification de fichiers
  sensibles (clés SSH, sudoers, shadow, pare-feu, unités systemd, hooks apt), arrêt des
  services de sécurité.
- **Anti-désactivation** : autocontrôle d'auditd, alerte si l'audit se tait, dead man's switch
  externe (healthchecks.io), alerte quand l'agent s'arrête.
- **Anti-bruit** : agrégation des échecs SSH par IP, digest des commandes tapées, sessions
  d'automatisation (CI) filtrées.
- **Simple** : un script Python sans dépendance externe, un service systemd durci
  (`NoNewPrivileges`, `ProtectSystem=strict`).

Sommaire : [Installation](#installation) · [Ce qui est surveillé](#ce-qui-est-surveille) ·
[Tester la détection](#tester-la-detection) · [Limites](#ce-qui-est-couvert-et-ce-qui-ne-lest-pas)

## Anti-desactivation

| Tentative | Detection |
|---|---|
| `systemctl stop/kill siem-agent`, crash | message d'arret (via `curl`, independant de Python) **avec la cause** : arret demande / tue par signal / crash |
| `systemctl disable` / `mask` | alerte « unite systemd modifiee » (watch recursif sur `/etc/systemd/system`) |
| `auditctl -D`, `auditctl -e 0`, `systemctl stop auditd` | alerte **immediate** (lignes `CONFIG_CHANGE` / `DAEMON_END`) + **autocontrole** toutes les 60 s (auditd actif, audit active, regle execve, nombre de regles) |
| auditd qui n'ecrit plus / lecture cassee | autocontrole : aucun evenement d'audit depuis `AUDIT_STALE_SECONDS` (300 s) |
| agent gele, VPS eteint, reseau coupe | **signal de vie** `HEARTBEAT_DISCORD_URL` : un message (2e salon) edite toutes les 5 min, « dernier signal il y a X min » calcule par Discord -> un silence se voit d'un coup d'oeil ; passe en 🛑 des l'arret de l'agent. Alerte automatique sur absence : optionnel via `HEARTBEAT_URL` (healthchecks.io) ou une tache planifiee externe |

**Trous** : l'horodatage du dernier signal reussi est persiste (`heartbeat_last`). Au signal
suivant (ou au redemarrage), un silence > 2 intervalles + 1 min (`HEARTBEAT_GAP_SECONDS`) est
signale sur le salon principal avec sa duree et sa cause probable : VPS redemarre (⚠️, via
`/proc/uptime`), agent arrete (⚠️), sinon agent gele / reseau ou Discord coupe (🚨). Un envoi en
echec ne fait pas avancer l'horodatage : le trou est signale au retour du reseau, une seule fois.
Le dernier trou reste affiche dans le message de signal de vie.

Degradation -> 1 alerte critique, rappel toutes les heures, puis « retablie ».
Apres `generate-audit-rules.sh`, l'agent est redemarre (nouvelle reference du nombre de regles).

## Commandes dangereuses (alerte immediate + mention)

Detectees sur chaque `execve` (avec ou sans terminal, y compris dans un conteneur), par categorie :

| Categorie | Exemples |
|---|---|
| Reverse shell / execution distante | `bash -i >& /dev/tcp`, `nc -e`, `curl … \| sh`, `base64 -d \| sh` |
| Destruction de donnees | suppression recursive de `/` ou d'un repertoire systeme, `dd of=/dev/vda`, `mkfs`, `wipefs` |
| Desactivation de la securite | `ufw disable/reset`, `iptables -F`, `nft flush`, `systemctl stop/disable/mask` auditd, siem-agent, ufw, ssh, tailscaled…, `auditctl -D / -e 0`, `tailscale funnel/down` |
| Effacement de traces | suppression/vidage d'historique shell ou de `/var/log`, `journalctl --vacuum` |
| Comptes et privileges | `useradd`, `userdel`, `usermod -aG sudo…`, `passwd`, `chpasswd`, `visudo`, setuid, `chattr +i` |
| Outil offensif / minage | `nmap`, `masscan`, `hydra`, `sqlmap`, `xmrig`, `stratum+tcp` |
| Executable en repertoire temporaire | execution depuis `/tmp`, `/dev/shm`, `/var/tmp` ; `chmod +x` ou telechargement vers ces dossiers |

`sudo X` puis `X` = une seule alerte (fenetre 15 s). Teste sur 40 commandes dangereuses et 36
commandes legitimes du VPS (nettoyage de `/tmp/…`, `systemctl restart`, `ufw status`, `tailscale serve`…).
Limite : les builtins du shell (`history -c`, `unset HISTFILE`, redirections `>`) ne font pas
d'`execve` et echappent a cette detection (les watches de fichiers couvrent les fichiers sensibles).

## Mentions (@everyone)

Les alertes les plus graves portent la mention `MENTION` (defaut `@everyone`) : commande suspecte,
modification de passwd/shadow/sudoers/authorized_keys/`/root/.ssh`/sshd/UFW/`/etc/profile.d`/
ancre de deploiement/cosign/credstore, neutralisation de l'audit, surveillance degradee, trou
inexplique, agent **tue ou plante** (un arret demande n'en porte pas). Jamais sur les Quadlet ni les
unites systemd, modifies a chaque deploiement CI. `allowed_mentions` est toujours explicite : un texte
controle par un attaquant (commande tapee contenant `@everyone`) ne peut pas notifier.

## Ce qui est surveille

- **Connexions SSH** reussies (user, IP, methode) et sessions ouvertes/fermees.
- **Echecs de login SSH**, agreges par IP sur une fenetre glissante (evite le
  flood en cas de brute-force).
- **Commandes sudo** executees.
- **Reverse shells / commandes suspectes** (`bash -i >&`, `/dev/tcp/`,
  `nc -e`, `socat exec`, `python -c socket...`, execution depuis `/tmp`,
  `curl | sh`, etc.) via auditd -> alerte immediate (severite critique).
- **Toutes les commandes tapees interactivement** (dans un vrai terminal,
  SSH/tty) sont capturees, mais envoyees sur Discord en **digest groupe par
  session** toutes les `TYPED_CMD_DIGEST_SECONDS` (20s par defaut) plutot
  qu'une alerte par commande — voir "Reduction du bruit" ci-dessous. C'est
  base sur le champ `tty` du log auditd (evenement noyau, pas de polling).
- **Modifications de fichiers sensibles**: `/etc/passwd`, `/etc/shadow`,
  `/etc/sudoers`, crontabs, config sshd/UFW/cloudflared, unites systemd,
  **`authorized_keys`** et **fichiers Quadlet** de chaque site (voir
  "Contextes de déploiement pris en charge" ci-dessous).
- Les commandes lancees **sans tty** (cron, services, scripts systeme) sont
  loguees uniquement en local dans `/var/log/siem-agent/events.log`
  (rotation automatique) pour eviter le bruit sur Discord — ce ne sont pas
  des commandes "tapees".

## Corrections de fond (pas juste du bruit)

En creusant la question "est-ce optimise ?", trois problemes reels (pas
cosmetiques) ont ete corriges :

1. **Attribution cassee pour les process conteneurises.** `auditd` remplit
   `auid` (utilisateur de connexion) avec le sentinel `4294967295` ("unset")
   pour tout process sans session de login -- **donc tous les process
   internes aux conteneurs Quadlet**. Le code faisait
   `auid or uid`, et comme le sentinel est une chaine non-vide, il l'affichait
   tel quel au lieu de retomber sur `uid`. Resultat avant fix : une alerte
   venant d'un conteneur compromis affichait `uid=4294967295` au lieu du vrai
   utilisateur. Corrige (`effective_uid()`).
2. **Evasion possible via l'encodage hex d'auditd.** `auditd` encode un
   argument `execve` en hexadecimal (sans guillemets) des qu'il contient un
   caractere non imprimable, au lieu de l'ecrire tel quel entre guillemets.
   Le parsing d'origine ne decodait pas ce cas : un attaquant glissant un
   caractere de controle dans sa commande de reverse shell la aurait fait
   apparaitre en hex brut, **contournant silencieusement** tous les regex de
   detection (qui comparent du texte ASCII). Corrige (`decode_execve_args()`),
   en verifiant sur la ligne brute si l'argument etait guillemete ou non.
3. **UID illisibles pour les alertes issues de conteneurs.** Avec Podman
   rootless, un process *a l'interieur* d'un conteneur a un UID remappe
   (user namespace, plage `/etc/subuid` de l'`app-SITE` proprietaire) qui ne
   correspond a aucun compte `/etc/passwd`. Une simple resolution
   `pwd.getpwuid()` aurait donc echoue a dire "c'est le site blog".
   `resolve_uid_name()` croise `/etc/passwd` **et** les plages `/etc/subuid`
   pour attribuer correctement l'alerte au bon site meme depuis l'interieur
   d'un conteneur.

## Reduction du bruit

Deux mecanismes limitent le volume de messages Discord sans perdre
d'information (tout reste dans `events.log`) :

1. **Digest des commandes tapees** : au lieu d'un message par commande, les
   commandes d'une meme session sont accumulees puis envoyees en **un seul**
   message toutes les `TYPED_CMD_DIGEST_SECONDS` (20s par defaut), avec
   deduplication des repetitions consecutives (`ls (x3)` au lieu de 3
   lignes). Les commandes **suspectes** (reverse shell) et les evenements
   critiques (fichiers sensibles, echecs de login) restent, eux, immediats
   (`FLUSH_INTERVAL_SECONDS`, 5s) — seule l'activite "normale" est lissee.
2. **Sessions d'automatisation filtrees** : les connexions SSH des
   utilisateurs `app-<slug>` (deploiements CI, forced-command)
   n'envoient plus d'alerte "Session ouverte/fermee" sur Discord — chaque
   deploiement CI ne generait aucune information utile en double message.
   Ces sessions n'ont de toute facon jamais de tty (donc jamais de digest de
   commandes) : si un jour l'une d'elles obtient un tty, c'est deja une
   anomalie captee ailleurs. Prefixe configurable via
   `AUTOMATION_USER_PREFIXES` (defaut `app-`).

## Contextes de déploiement pris en charge

L'agent s'adapte à plusieurs configurations courantes :

- **SSH restreint** (VPN, bastion ou liste blanche) : quand SSH n'est pas exposé à internet,
  toute alerte de connexion ou d'échec SSH devient un signal fort.
- **Comptes de déploiement automatisés** (forced-command, `no-pty`) : sans tty, leurs sessions
  ne sont jamais signalées comme « commande tapée » ; seules les frappes humaines remontent.
  Préfixe configurable via `AUTOMATION_USER_PREFIXES`.
- **Applications derrière un reverse proxy ou un CDN** : le risque résiduel principal est une
  RCE applicative qui ouvre un reverse shell sortant. La détection par motif sur `execve`
  (auditd) couvre ce scénario, même quand le trafic sortant n'est pas filtré.
- **Conteneurs rootless (Podman / Quadlet)** : les `authorized_keys` et fichiers Quadlet de
  chaque utilisateur applicatif sont découverts par `generate-audit-rules.sh`, qui génère
  `/etc/audit/rules.d/siem-dynamic.rules`. À relancer après la création d'un nouvel
  utilisateur applicatif.

## Choix d'architecture (compromis perf)

- `auditd` (kernel-level) plutot que des hooks bash: plus fiable (capture
  aussi cron, su, scripts), pas de fork supplementaire par commande tapee.
- Un seul daemon Python (stdlib uniquement, aucune dependance a installer)
  qui `tail -f`/`journalctl -f` les sources en continu (pas de polling actif).
- Les alertes sont **groupees** et envoyees toutes les 5s max vers Discord,
  jamais une requete HTTP par evenement.
- Le service systemd est borne: `MemoryMax=100M`, `CPUQuota=15%`.

## Installation

1. Copier ce dossier sur le VPS (`scp -r vps-siem-discord/ user@vps:~/`).
2. Sur le VPS:
   ```bash
   cd vps-siem-discord
   sudo bash install.sh
   ```
3. Editer `/etc/siem-agent/config.env` et renseigner `DISCORD_WEBHOOK_URL`.
4. Demarrer le service:
   ```bash
   sudo systemctl enable --now siem-agent
   ```
5. Verifier:
   ```bash
   sudo journalctl -u siem-agent -f
   ```
   Un message "SIEM agent demarre" doit apparaitre dans le salon Discord
   cible.

## Tester la detection

Depuis une session SSH sur le VPS (dans un environnement de test/CTF, pas en
prod critique):

```bash
# Simule un pattern de reverse shell (ne se connecte nulle part si le port
# n'existe pas, juste pour declencher la detection)
bash -c 'echo test > /dev/null; nc -e /bin/sh 127.0.0.1 4444' 2>/dev/null || true
```

Une alerte critique doit apparaitre sur Discord dans les 5 secondes.

## Ce qui est couvert (et ce qui ne l'est pas)

Reponse honnete a "est-ce que tout ce qu'un utilisateur peut faire est
logue ?" : non, pas *tout*, mais l'essentiel du perimetre pertinent pour un
petit VPS l'est.

| Categorie | Couvert | Comment |
|---|---|---|
| Connexion SSH (succes/echec) | Oui | `journalctl -t sshd` |
| Session ouverte/fermee (SSH, `su -l`, console) | Oui | `systemd-logind` (source generique, pas seulement SSH) |
| Commande tapee interactivement (tty) | Oui | `auditd` execve + filtre `tty` |
| Reverse shell / exec suspect | Oui (heuristique) | patterns regex sur `execve` |
| `sudo` | Oui | `journalctl -t sudo` |
| Changement d'utilisateur (`su`) | Oui | capte via `systemd-logind` (session) + l'`execve` de `su` lui-meme si tape en tty |
| Lancement de service (`systemctl start`) | Partiel | c'est un `execve`, donc en log local ; alerte Discord seulement si tape en tty ou si le service lance quelque chose de suspect |
| Lecture de `/etc/shadow` | Oui | seul fichier ou la lecture est surveillee (rare et significative) |
| Lecture d'autres fichiers (`passwd`, configs app, etc.) | **Non** | volontairement exclu — `/etc/passwd` par exemple est lu en continu par des dizaines de process systeme, l'activer noierait tout le reste sous du bruit |
| Modification de fichiers sensibles (cles, sudoers, cron, configs sshd/UFW/cloudflared/systemd, Quadlet) | Oui | watches `auditd` dedies |
| RCE "in-process" (le process compromis n'execute jamais de nouvelle commande, ouvre juste un socket directement) | **Non** | angle mort reel : la detection repose sur `execve`, donc un exploit qui fait tout en memoire sans spawner de process echappe a ce SIEM. Le detecter demande de l'audit reseau (syscall `connect`) ou un outil eBPF type Falco — hors du compromis perf choisi ici |
| Desactivation de la surveillance elle-meme (root tue `siem-agent`/`auditd`) | Partiel | une derniere alerte Discord part au moment de l'arret de `siem-agent` (`ExecStopPost`, independant du process Python) ; mais si l'attaquant coupe `auditd` en amont sans jamais declencher d'evenement suspect, rien ne remonte — c'est une limite inherente a toute supervision locale non off-box en continu |

## Autres limites connues

- `auditd` capture les `execve()`, donc les builtins bash purs (`cd`,
  `export`, alias sans exec) n'apparaissent pas dans le log de commandes.
  Ce n'est pas un probleme pour la detection de reverse shells (qui font
  toujours un `execve`), seulement pour un log exhaustif de la frappe.
- Les patterns de detection sont des heuristiques (regex). Un attaquant qui
  obfusque fortement sa commande peut passer au travers. Ce n'est pas un
  IDS complet type Wazuh/OSSEC, mais un filet leger adapte a un petit VPS.
- Le service tourne en `root` (necessaire pour lire `audit.log` et les logs
  systemd de `sshd`), avec un durcissement systemd (`ProtectSystem=strict`,
  `NoNewPrivileges`, etc.) pour limiter la surface.
- `ExecStopPost` se declenche a **chaque** arret, y compris un redemarrage
  automatique apres crash (`Restart=on-failure`) : une sequence "arrete puis
  redemarre" en quelques secondes est normale en cas de crash isole, pas
  forcement une compromission.

## Aller plus loin (si besoin un jour)

Si le besoin grandit, des outils dedies existent (Wazuh, Falco, OSSEC) avec
bien plus de regles et une communaute de signatures a jour — mais ils sont
nettement plus lourds en ressources, ce qui ne correspondait pas a la
contrainte de perf du VPS actuel.

### Option architecture : brancher directement sur le dispatcher auditd

Actuellement, `audit_tailer()` fait `tail -F /var/log/audit/audit.log` : auditd
ecrit sur disque, on relit ce fichier en continu. Ca fonctionne bien (I/O
quasi nulle, `tail -F` est deja base sur inotify) mais il existe une methode
plus directe : auditd sait **dispatcher les evenements en temps reel** a un
programme externe via `/etc/audit/plugins.d/` (le paquet `audispd-plugins`
deja installe le permet), sans passer par le disque. Ca supprimerait
l'aller-retour disque pour chaque evenement et reduirait un peu la latence.

Pas implemente ici car : ca transforme le daemon en deux process couples
(un plugin gere par auditd + le daemon principal relies par un socket),
pour un gain marginal sur un VPS a 2 sites avec un volume d'`execve` deja
tres faible — plus de pieces mobiles pour un benefice qui ne se justifie pas
a cette echelle. Si le volume d'evenements grossit significativement un
jour (beaucoup plus de sites, gros trafic), ca vaudra le coup d'y revenir.

## Historique

### 29/09/2026 : revue avant la première installation

Corrections testées sur Debian 13 / OpenSSH 10 :

- **SSH invisible** : OpenSSH >= 9.8 journalise les authentifications sous `sshd-session`
  (plus `sshd`) -> l'agent suit desormais les deux identifiants.
- **Echecs SSH** : les mots de passe etant desactives, les echecs reels sont `Invalid user`,
  cle refusee (`Failed publickey`), `Connection closed by invalid/authenticating user`,
  `maximum authentication attempts` -> tous reconnus (plus seulement `Failed password`).
- **Nouvelles surveillances** : `/root/.ssh`, hooks apt (`/etc/apt/apt.conf.d`,
  `sources.list.d`), `/etc/profile.d`, `/usr/local/sbin` (ancre de deploiement vps-monitor),
  `cosign`, `/etc/credstore`, config Tailscale, et les unites systemd utilisateur
  `~/.config/systemd/user`.
- **Audit jamais traite** : l'agent attendait la ligne `type=EOE` pour traiter un evenement,
  mais auditd ne l'ecrit pas dans `audit.log` -> aucune commande suspecte, commande tapee ni
  modification de fichier n'etait jamais signalee. Un evenement est desormais cloture sur
  `PROCTITLE` (derniere ligne d'un syscall) ou a l'arrivee de l'evenement suivant.
- **Envoi Discord bloque** : Cloudflare (devant Discord) rejette le User-Agent par defaut de
  Python (`403 error code: 1010`) -> toutes les alertes etaient perdues. User-Agent explicite ;
  chaque envoi reussi est journalise (`discord: N message(s) envoye(s)`).
- **Alerte d'arret jamais envoyee** : `stop_notify.sh` ecrivait l'emoji en `\xF0\x9F...` dans une
  chaine bash -> JSON invalide, rejete, echec masque par `|| true`. JSON desormais genere par
  `python3 json.dumps`, echecs traces via `logger`, cause d'arret incluse.
- **Bruit** (alerte-fatigue) :
  - une modification de fichier surveille = une rafale d'appels systeme (`sed -i` : temporaire,
    rename, chown) -> regroupee en **une** alerte par (type de fichier, utilisateur) et par
    fenetre de `FILE_WATCH_DIGEST_SECONDS` (10 s), avec les fichiers reels et les outils ;
  - lectures de `/etc/shadow` par `unix_chkpwd` / `sshd-session` (chaque sudo et connexion) :
    journal local seulement ; toute autre lecture/ecriture reste critique ;
  - « Commandes tapees » : seulement si le parent est un **shell interactif** (lu dans /proc) ;
    les commandes de scripts, de `$(...)` et des helpers PAM ne polluent plus le digest
    (elles restent dans `events.log`, et la detection des commandes suspectes s'y applique).
- **Installation** : Debian 13 n'installe plus `cron` -> `/etc/crontab` et `/var/spool/cron`
  absents ; auditd aurait refuse ces regles. `install.sh` ne charge que les chemins presents
  et verifie que la regle `execve` est bien active.
