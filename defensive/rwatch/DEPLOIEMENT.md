# Déploiement de rwatch en service systemd sur le Pi

Objectif : rwatch démarre au boot, écoute `wlan0` en continu, redémarre s'il
plante, et s'arrête proprement. Il tourne sous un utilisateur dédié non-root,
avec la seule capacité `CAP_NET_RAW`, et son jeton d'authentification est fourni
par systemd (jamais dans la config versionnée ni dans l'environnement).

Toutes les commandes sont à lancer sur le Pi, en `sudo`.

## 1. Le binaire

Installer le binaire arm64 de la release (voir le README de rwatch) :

```bash
sudo install -m 0755 rwatch /usr/local/bin/rwatch
rwatch --version
```

## 2. L'utilisateur dédié

Un compte de service, sans shell ni répertoire personnel, qui ne sert qu'à
faire tourner rwatch :

```bash
sudo useradd --system --no-create-home --shell /usr/sbin/nologin rwatch
```

## 3. La configuration

```bash
sudo install -d -o root -g root -m 0755 /etc/rwatch/rules
sudo install -o root -g root -m 0644 rwatch.toml           /etc/rwatch/rwatch.toml
sudo install -o root -g root -m 0644 rules/arp_spoofing.toml /etc/rwatch/rules/
sudo install -o root -g root -m 0644 rules/mqtt_impersonation.toml /etc/rwatch/rules/
```

La config appartient à root et n'est modifiable que par lui : les associations
de confiance décident de ce que rwatch tient pour légitime.

## 4. Le jeton d'authentification

Le jeton que rwatch présente au dashboard. Il appartient à root, en lecture
seule, et n'est JAMAIS versionné :

```bash
# Générer un jeton aléatoire (ou utiliser celui convenu avec le dashboard).
openssl rand -hex 32 | sudo tee /etc/rwatch/token >/dev/null
sudo chown root:root /etc/rwatch/token
sudo chmod 0400 /etc/rwatch/token
```

systemd lira ce fichier (`LoadCredential=token:/etc/rwatch/token`) et le
placera dans un ramfs privé au service ; rwatch le récupère grâce à
`credential = "token"` dans `[output.http]`. Le secret ne transite donc ni par
l'environnement, ni par la configuration.

Le même jeton doit être configuré côté dashboard, qui refuse (401) toute alerte
sans `Authorization: Bearer <jeton>` valide.

## 5. Le service

```bash
sudo install -o root -g root -m 0644 rwatch.service /etc/systemd/system/rwatch.service
sudo systemctl daemon-reload
sudo systemctl enable --now rwatch.service
```

## 6. Vérifier

```bash
systemctl status rwatch.service          # doit être "active (running)"
journalctl -u rwatch.service -f          # les messages [*]/[!] de rwatch
```

Au démarrage, rwatch doit afficher ses règles actives, l'écoute sur wlan0 en
mode promiscuité, et l'émission HTTP (jeton chargé). Aucune alerte sur du
trafic normal.

### Tester l'arrêt propre

```bash
sudo systemctl stop rwatch.service
journalctl -u rwatch.service | tail -5   # doit montrer le résumé final de rwatch
```

rwatch reçoit SIGTERM, vide sa file d'alertes, puis quitte : aucune alerte
déjà levée n'est perdue.

### Tester la détection

Rejouer une attaque (ARP ou MQTT) depuis le poste attaquant, puis :

```bash
journalctl -u rwatch.service | grep arp_spoofing     # ou mqtt_impersonation
```

L'alerte JSON doit apparaître (sortie standard, capturée par journald), et
être postée au dashboard si celui-ci écoute.

## Dépannage

- **`Permission denied` au démarrage de la capture** : vérifier
  `AmbientCapabilities=CAP_NET_RAW` et que le binaire n'a pas, en plus, une
  capability `setcap` contradictoire (`getcap /usr/local/bin/rwatch` doit être
  vide : c'est systemd qui accorde la capacité au service).
- **`$CREDENTIALS_DIRECTORY est absent`** : le service n'a pas la ligne
  `LoadCredential=`, ou rwatch a été lancé à la main hors systemd.
- **Le dashboard refuse les alertes (401)** : le jeton de `/etc/rwatch/token`
  ne correspond pas à celui attendu côté dashboard.
- **rwatch redémarre en boucle** : `journalctl -u rwatch.service` donne la
  raison (config invalide, interface absente). La config est validée au
  démarrage, donc l'erreur est explicite.
