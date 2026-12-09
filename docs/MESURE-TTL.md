# Mesure du TTL d'ARP-001 sur le labo

**Objectif.** Régler `binding_ttl_secs` (règle ARP-001 de rwatch) sur des
données plutôt que sur une valeur par défaut. Le TTL doit dépasser
confortablement le plus long silence de la machine la plus discrète : sinon,
une machine légitime « expire », et une autre MAC peut prendre son IP sans
alerte.

**Méthode.**
1. Enregistrement du trafic normal sur `wlan0`, avec les objets du labo et
   sans aucune autre machine sur le WiFi (session de travail par `eth0`) :
   `rnifler -i wlan0 --promisc -f "arp or ip or ip6" -w <dossier>`
   (rnifler 1.2.0, lancé avec `nohup timeout 1h`).
2. Mesure du plus long silence de chaque machine avec
   `cargo run --example silences -- <capture>.pcap` (rwatch). L'outil compte
   exactement ce que compte ARP-001 : les revendications ARP, puis le trafic
   IPv4 dont l'IP ET la MAC correspondent à une association apprise.
3. Plusieurs instantanés au cours de la capture : la mesure est retenue quand
   le plus long silence cesse d'augmenter.

## Mesure 1 — 2026-11-18, 60 min, labo incomplet (caméra non connectée)

| Instantané | Pi | Capteur | Actionneur |
|---|---|---|---|
| 16 min | 5,0 s | 5,0 s | 22,7 s |
| 23 min 40 s | 5,0 s | 5,0 s | 22,7 s |
| 59 min 58 s | 5,0 s | 5,0 s | 22,7 s |

Convergence dès 16 minutes. La caméra manquait (seulement deux stations
associées au point d'accès) : mesure refaite avec le labo complet.

## Mesure 2 — 2026-11-18, 45 min 21 s, labo complet, flux vidéo non consulté

| Machine | IP | MAC | Trames | Plus long silence |
|---|---|---|---|---|
| Pi (passerelle, broker) | 192.168.60.1 | d8:3a:dd:fa:07:38 | 1639 | 5,0 s |
| Caméra | 192.168.60.50 | c8:85:41:e3:fa:04 | 46 | 60,0 s |
| Capteur | 192.168.60.105 | 70:4b:ca:03:7d:74 | 1489 | 5,0 s |
| Actionneur | 192.168.60.124 | 20:50:0d:29:e1:f0 | 424 | 17,2 s |

**Interprétation.**
- Capteur : une publication MQTT toutes les 5 s ; le Pi lui répond au même
  rythme.
- Actionneur : trafic de maintien de sa connexion MQTT (abonné), 17 à 23 s
  selon la mesure.
- Caméra : sans consultation du flux, sa seule activité est une annonce ARP
  environ toutes les 60 s (46 trames en 45 min). C'est la machine la plus
  discrète, et son activité repose entièrement sur ces annonces.

## Conclusion

- Plus long silence observé : **60 s** (caméra, au repos : le pire cas).
- **`binding_ttl_secs = 300` est conservé** : marge de 5 fois. La caméra peut
  perdre jusqu'à quatre annonces consécutives sans expirer.
- Réduire le TTL n'apporterait rien ici (il ne sert qu'à accepter plus vite un
  changement de MAC légitime, et les MAC du labo sont fixes) ; l'allonger
  n'apporterait rien non plus (aucun objet ne se tait assez longtemps pour
  qu'un attaquant en profite).
- Toutes les machines ont en plus une **association de confiance** : le TTL ne
  s'applique qu'aux machines inconnues. Pour la caméra, dont l'activité ne
  tient qu'à ses annonces ARP, c'est la protection principale.

La mesure ne change pas la valeur par défaut : elle la **justifie**, avec une
marge chiffrée.
