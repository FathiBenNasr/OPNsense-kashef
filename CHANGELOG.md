# Journal des modifications

Format [Keep a Changelog](https://keepachangelog.com/fr/1.1.0/), versions [SemVer](https://semver.org/lang/fr/).

## [Non publié]

## [0.1.0] — 2026-12-02

### Ajouté

- Page **Rapports > Kashef audit** : réglages (serveur, clé d'API, langue, pseudonymisation), préparation d'une copie
  nettoyée de la configuration, relecture avec SHA-256 et liste des retraits, envoi après confirmation, suivi de
  l'analyse, téléchargement du rapport, suppression sur le serveur et localement.
- Nettoyage : secrets retirés (mots de passe, clés, OTP, RADIUS, LDAP, SNMP, DNS dynamique, OpenVPN, WireGuard, clé
  du greffon), drapeaux et communautés par défaut conservés, noms pseudonymisés de façon cohérente ; DTD refusées.
- Tests : nettoyage, refus d'une autre empreinte et du HTTP, parcours complet contre un serveur Kashef local en HTTPS.
  Non encore essayé sur un OPNsense réel.
