# Journal des modifications

Format [Keep a Changelog](https://keepachangelog.com/fr/1.1.0/), versions [SemVer](https://semver.org/lang/fr/).

## [Non publié]

## [0.2.2] — 2026-12-02

### Corrigé

- Téléchargement du rapport : la page répondait « Unexpected error, check log for details » au lieu du PDF. L'action
  renvoyait l'objet réponse, que la classe de base de l'API d'OPNsense tente d'encoder en JSON ; elle n'en renvoie
  plus aucun, comme les téléchargements du cœur d'OPNsense. Premier essai sur un pare-feu réel.

## [0.2.1] — 2026-12-02

### Corrigé

- Installation d'essai (`tools/install-dev.sh`) : les caches du menu et des droits sont aussi vidés dans
  `/var/lib/php/tmp`, leur emplacement sur les versions récentes d'OPNsense ; sans cela l'entrée
  « Reporting > Kashef audit » n'apparaissait pas après l'installation.

## [0.2.0] — 2026-12-02

### Modifié

- Le rapport est récupéré **en PDF** (`report.pdf`) : les clés d'API communautaires de Kashef ne donnent plus que le
  PDF depuis Kashef 1.81.1. Le téléchargement depuis la page du greffon livre donc un PDF ; une réponse qui n'en est
  pas un est refusée.

## [0.1.0] — 2026-12-02

### Ajouté

- Page **Rapports > Kashef audit** : réglages (serveur, clé d'API, langue, pseudonymisation), préparation d'une copie
  nettoyée de la configuration, relecture avec SHA-256 et liste des retraits, envoi après confirmation, suivi de
  l'analyse, téléchargement du rapport, suppression sur le serveur et localement.
- Nettoyage : secrets retirés (mots de passe, clés, OTP, RADIUS, LDAP, SNMP, DNS dynamique, OpenVPN, WireGuard, clé
  du greffon), drapeaux et communautés par défaut conservés, noms pseudonymisés de façon cohérente ; DTD refusées.
- Tests : nettoyage, refus d'une autre empreinte et du HTTP, parcours complet contre un serveur Kashef local en HTTPS.
  Non encore essayé sur un OPNsense réel.
