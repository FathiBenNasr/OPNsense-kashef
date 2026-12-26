# Journal des modifications

Format [Keep a Changelog](https://keepachangelog.com/fr/1.1.0/), versions [SemVer](https://semver.org/lang/fr/).

## [Non publié]

- Guide : une clé communautaire demandée depuis le greffon reçoit le plan de changements (Kashef 1.166.1).

- Captures `cle.png`, `relecture.png`, `rapports.png` et `journalisation.png` refaites sur la 0.11.1 (stargate, OPNsense 26.7.10), compte de banc temporaire supprimé ensuite.
- `abonnement.png` refaite sur la 0.11.1 (pare-feu client avec abonnement Zenarmor, section seule, nom d'hôte masqué), compte de banc temporaire supprimé ensuite.
- README : section des réglages recommandés décrite, captures de la licence gratuite et de l'abonnement côte à côte, version 0.11.0.
- Captures refaites pour la 0.11.0 (section fusionnée, réglages Zenarmor grisés sans licence ; `abonnement.png` : la même section sur un pare-feu avec abonnement) ; le banc vérifie aussi le refus de l'API Zenarmor sans le privilège.

## [0.15.1] — 2026-12-26

### Corrigé

- `make lint` : le fichier des clés épinglées est installé dans `/usr/local/etc/kashef/plan_keys.json` (un fichier non
  exécutable sous `scripts/` est refusé). La 0.15.0 n'a pas été publiée ; la 0.15.1 en est la première publication.

## [0.15.0] — 2026-12-26

### Sécurité

- **Plans de changements signés** (Kashef 1.210.0, contrat 0.3.87) : le plan reçu n'est gardé que s'il porte une
  signature **Ed25519 et ML-DSA-65** valide d'une clé épinglée dans le paquet (`plan_keys.json`), et s'il est encore
  dans sa période de validité (24 h). Un plan non signé, altéré, signé par une autre clé ou expiré est refusé avant
  toute relecture : un serveur Kashef compromis ou un intermédiaire ne peut plus faire appliquer de plan. Sans module
  `cryptography` ou sans fichier de clés, tout plan est refusé (échec fermé). Première amélioration de la revue
  contradictoire du 26 décembre 2026.

## [0.14.0] — 2026-12-26

### Sécurité

- **Plan de changements : règle de passage refusée quand une autre route le même trafic** (revue contradictoire du
  26 décembre 2026). Désactiver ou supprimer une règle de passage active est refusé (« Une autre règle de passage de
  cette interface route, limite ou marque ») dès qu'une autre règle de passage active — MVC ou ancienne, sur la même
  interface, flottante ou sur toutes les interfaces — porte une passerelle, une redirection, une limite ou une marque :
  le trafic que laissait passer la règle retirée pourrait tomber sur celle-là et sortir par une autre passerelle, hors
  du VPN. Le recouvrement des deux règles ne se prouve pas ici : échec fermé, la décision reste à l'administrateur.

## [0.13.3] — 2026-12-25

### Ajouté

- **Pare-feu déjà inscrit reconnu** (demande du propriétaire) : quand une destination syslog TLS active utilise un
  certificat émis par Raqib (inscription par cette page ou à la main), la section « Inscription à Raqib » affiche
  « Déjà inscrit », le nom du certificat et sa date de fin, sans bouton de demande. Une demande y est refusée sur le
  pare-feu même, sans rien envoyer à Raqib ni créer de clé.

## [0.13.2] — 2026-12-25

### Corrigé

- `make style` : quatre lignes de `Texts.php` dépassaient 120 octets (lettres accentuées) ; le test compte désormais
  les caractères et les octets. La 0.13.2 est la première version de l'inscription à Raqib publiée dans le dépôt de
  paquets (0.13.0 et 0.13.1 ne l'ont pas été).

## [0.13.1] — 2026-12-25

### Corrigé

- `make style` : avertissement phpcs dans `raqib_install.php` (fonction déclarée dans un script qui agit). Non publiée.

## [0.13.0] — 2026-12-25

### Ajouté

- **Inscription à Raqib** (demande du propriétaire) : un bouton envoie les journaux du pare-feu à Raqib sans copier
  aucun fichier.
  - La clé privée est créée sur le pare-feu et ne le quitte pas.
  - Une demande de certificat part avec la clé Kashef du pare-feu ; la page affiche l'empreinte de la clé, que
    l'administrateur de Raqib compare avant d'approuver.
  - Une fois le certificat signé, la page installe l'autorité de Raqib, le certificat et la destination syslog TLS.
  - Un certificat qui ne porte pas cette clé ou ce nom est refusé.
- Réglage **Serveur Raqib** (`https://raqib.convergent.tn` par défaut). Nécessite Raqib 0.82.0 et Kashef 1.191.0.

## [0.12.1] — 2026-12-23

### Corrigé

- Deux lignes PHP de plus de 120 caractères (`make style` : avertissements dans `RulesController.php` et
  `Texts.php`) ; un test vérifie désormais la longueur en caractères, comme phpcs.

## [0.12.0] — 2026-12-23

### Ajouté

- **Changements de règles proposés par Kashef** (privilège distinct « Firewall: Kashef rule changes ») : la page
  récupère le plan de la dernière analyse (Kashef 1.166.0, `GET /devices/{ext}/change-plan`) — désactiver une règle
  jamais atteinte, supprimer une règle redondante ou déjà désactivée, rien d'autre. Chaque règle est revérifiée sur le
  pare-feu ; une règle de blocage active, ou qui route, limite ou marque le trafic, n'est jamais touchée.
- **Copie d'abord, retour arrière automatique** : la configuration est copiée dans `/conf/kashef/` avant chaque
  application ; sans « Garder les changements » dans les 120 secondes, un minuteur sur le pare-feu la restaure et
  recharge le filtre, même si la page a perdu le pare-feu. « Revenir en arrière maintenant » et « Remettre les règles
  modifiées ici » ensuite.



### Sécurité

- Revue adverse des réglages appliqués (docs/SECURITE.md) : les données d'annulation Zenarmor sont lues, fusionnées et
  écrites sous le verrou de la configuration. Deux administrateurs appliquant en même temps ne s'en font plus perdre ;
  aucune révision de configuration n'est créée quand rien ne change.

## [0.11.0] — 2026-12-11

### Ajouté

- **Nouveaux réglages Zenarmor recommandés** (demande du propriétaire), dans la section « Réglages recommandés par Kashef » :
  - bloquer Malware/Virus et Phishing là où une politique les laisse passer (sans abonnement) ;
  - bloquer le DNS sur HTTPS, qui contourne le filtrage et les journaux DNS (sans abonnement) ;
  - bloquer les catégories avancées malveillantes : botnets, épidémies récentes, sites compromis, logiciels espions,
    enregistreurs de frappe, tunnels DNS (abonnement Zenarmor) ;
  - envoyer les sessions Zenarmor (connexions, web, DNS, TLS, alertes) à Raqib par le journal local (abonnement Zenarmor,
    pare-feu client de Raqib, confirmation séparée : données personnelles).
- **Licence** : un réglage que la licence Zenarmor ne permet pas (gratuite ou expirée) est grisé avec la raison, jamais
  appliqué ; c'est la vérification de Zenarmor elle-même (`LicenseUtils::checkLimits`) qui en juge. Sans elle, rien de
  payant n'est proposé.
- Tout passe par les classes de Zenarmor (pages Security, App Controls, Reporting & Data) et s'annule ici.

## [0.10.1] — 2026-12-11

### Modifié

- **Une seule section « Réglages recommandés par Kashef »** (demande du propriétaire) : la journalisation pour Raqib et les
  réglages Zenarmor y forment deux groupes, avec un seul bouton « Activer les lignes cochées » et une seule annulation.
  Le groupe Zenarmor s'affiche aussi sur un pare-feu qui n'envoie pas ses journaux à Raqib.
- Un seul privilège, renommé « Reporting: Kashef recommended settings » (même clé d'ACL que l'ancien « Kashef logging for
  Raqib » : les droits déjà donnés restent). Le privilège « Kashef Zenarmor settings » de la 0.10.0 disparaît.

## [0.10.0] — 2026-12-11

### Ajouté

- **Réglages Zenarmor recommandés par Kashef** (demande du propriétaire). Quand Zenarmor est installé, une section montre
  deux réglages disponibles sans abonnement et les active d'un clic, après confirmation :
  - **Cloud Threat Intelligence** (Zenarmor → Settings → Cloud Threat Intelligence) ;
  - **Bloquer QUIC** : l'application « Quic UDP Connection » bloquée dans chaque politique locale active. Les politiques
    gérées depuis Zenconsole sont comptées et laissées telles quelles.
- Le changement passe par les classes de Zenarmor, comme ses propres pages (moteur, fichiers de règles et Zenconsole
  restent d'accord) ; **Annuler les changements faits ici** remet ce qui a été activé, sauf ce qui a changé depuis.
- Privilège distinct « Reporting: Kashef Zenarmor settings ». Tests : `tests/ZenarmorFixTest.php`.

### Documentation

- Installation : mettre d'abord OPNsense à jour, sinon il peut refuser le greffon (« Installation out of date »). Constaté en
  installant la 0.9.0 sur un OPNsense 26.7 neuf.

## [0.9.0] — 2026-12-08

### Ajouté

- **Audit de Zenarmor** (demande du propriétaire). Quand Zenarmor est installé, la page le dit et propose de joindre ses
  politiques à la copie : catégories, applications et sites bloqués ou autorisés, interfaces protégées, inspection TLS.
  Le rapport contient alors le chapitre Zenarmor de Kashef. Option décochée par défaut.
- Ce qui est joint s'affiche en entier avant l'envoi, sous la copie de la configuration ; une seule empreinte couvre les deux.
- Avec l'analyse à chaque changement, un changement fait dans Zenarmor n'est pas attribué à la configuration : la
  configuration gardée est d'abord renotée avec les réglages actuels de Zenarmor. Un changement fait seulement dans
  Zenarmor ne lance pas d'analyse.

### Sécurité

- **Adresses de courriel** : malgré la pseudonymisation, celles que Zenarmor ou un autre greffon range dans des champs à
  lui (compte, expéditeur, destinataires des rapports) partaient dans la copie, comme le numéro de client, l'identifiant
  cloud et le domaine local de Zenarmor. Toute adresse est maintenant remplacée, quel que soit le champ.
- La base de Zenarmor contient aussi un mot de passe de messagerie, des clés d'API et des utilisateurs : elle n'est jamais
  envoyée. Une base neuve est construite avec une liste fixe de tables et de colonnes. Test : `tests/test_zenarmor.py`.

## [0.8.2] — 2026-12-07

### Corrigé

- **Analyse à chaque changement : plus de fausse alerte quand seul le serveur Kashef a changé.** De nouveaux contrôles
  côté serveur faisaient baisser la note d'une configuration inchangée. La configuration gardée est maintenant renotée
  par la même version du serveur avant la comparaison ; à l'inverse, un serveur plus indulgent ne masque plus une vraie
  baisse. Si cette seconde analyse est impossible (limite du jour), l'alerte est maintenue.
- La première analyse n'est plus comparée à une analyse plus ancienne faite à la main : elle sert de référence.

### Documentation

- **Installation par l'interface d'OPNsense** : installé par `pkg install`, le greffon s'affichait « misconfigured ».

## [0.8.1] — 2026-12-07

### Modifié

- **Description du paquet** (demande du propriétaire) : Kashef y est présenté comme notre service en ligne, et non comme
  un serveur que l'on pourrait installer chez soi.

### Ajouté

- **Notre propre dépôt de paquets**, signé (RSA 4096) : le greffon s'installe par `pkg install` et se met à jour avec
  OPNsense. Paquet pour OPNsense 26.7 (amd64).

### Documentation

- README : les essais qui dialoguent avec Kashef ne tournent que chez nous.
- Installation par le dépôt de paquets ; l'analyse à chaque changement figure dans le chapitre Exploitation.

## [0.8.0] — 2026-12-06

### Ajouté

- **Supprimer plusieurs rapports d'un coup** (demande du propriétaire) : une case par ligne, une case pour tout
  sélectionner et un bouton pour la sélection, comme dans les tableaux d'OPNsense. Un rapport que le serveur n'a pas pu
  supprimer reste dans la liste.
- **Journalisation pour Raqib** (demande du propriétaire) : la page montre ce que le pare-feu n'envoie pas encore et
  l'active si l'administrateur le coche et confirme : alertes Suricata, blocages de CrowdSec, refus par défaut, règles
  sans journalisation, destination trop filtrée, requêtes DNS (données personnelles : confirmation séparée). Rien n'est
  coché d'avance, et tout s'annule depuis la page.
- Réservé aux pare-feu qui envoient déjà leurs journaux à Raqib en TLS avec un certificat émis par lui.
- La page prévient quand Suricata tourne sans aucun jeu de règles installé.

### Sécurité

- Nouveau privilège « Reporting: Kashef logging for Raqib » : lire les audits ne donne pas le droit de changer la
  journalisation. La liste des réglages est fixe et locale : aucun serveur ne peut la choisir ni la déclencher.

## [0.7.0] — 2026-12-04

### Ajouté

- **Analyse à chaque changement** (demande du propriétaire ; option « Analyser chaque changement », décochée par
  défaut). Après chaque enregistrement de la configuration (crochet `rc.syshook.d/config/50-kashef`, plus une
  vérification toutes les 15 minutes par `cron.d/kashef.cron`), une fois les enregistrements terminés, la copie
  expurgée part sans nouvelle confirmation et sa note est comparée à celle de la **configuration gardée**. Une note
  plus basse affiche une alerte dans l'état du système de chaque page (`KashefStatus`), et la page du greffon montre
  ce qui a changé (secrets masqués, règles repérées par leur UUID) avec deux choix :
  - **Garder le changement** : la configuration actuelle devient la référence ;
  - **Revenir à la configuration gardée** : toute la configuration est restaurée depuis la copie locale, puis les
    services sont rechargés (choix du propriétaire : toute la configuration plutôt que les seules règles).
  Un enregistrement sans changement (seule la révision diffère) n'envoie rien. Pour les règles et les alias, l'alerte
  arrive en général avant le clic sur **Appliquer**.
- **Rapport par courriel** (option « Envoyer chaque rapport par courriel », cochée par défaut avec la précédente) : le
  serveur Kashef (1.113.0) envoie le PDF et la note avant et après à l'adresse de la clé d'API, jamais à une adresse
  fournie par le greffon.
- Le greffon fait de la place lui-même : quand 20 rapports sont gardés, sa plus ancienne analyse automatique est
  supprimée (jamais une analyse envoyée à la main).
- Tests : `tests/test_watch.py`.

## [0.6.0] — 2026-12-04

### Modifié

- **Chaque pare-feu est son propre équipement chez Kashef** (choix du propriétaire). Jusqu'ici, tous les pare-feu
  envoyaient l'identifiant fixe `opnsense-plugin` : ceux qui partageaient une clé ne faisaient qu'un seul équipement
  chez Kashef, leurs évolutions se mélangeaient, et l'usage des règles appris par Raqib ne pouvait pas rejoindre leur
  rapport. L'identifiant est désormais `opnsense-` suivi de 16 caractères tirés (SHA-256) de l'UUID du pare-feu
  (`/etc/hostid`) : stable, propre à chaque pare-feu, et il ne révèle ni l'UUID ni le nom d'hôte. Sans UUID, un
  identifiant aléatoire est tiré une fois et gardé. `configctl kashef info` le donne (`device_id`), pour l'indiquer
  à Raqib.
- Conséquence : le premier rapport après la mise à jour n'a pas de section « Évolution » (nouvel équipement chez
  Kashef).

## [0.5.2] — 2026-12-04

### Modifié

- **Boutons de la liste des rapports aux icônes d'OPNsense** (demande du propriétaire) : télécharger
  `fa-cloud-download`, supprimer `fa-trash-o`, sur des boutons `btn-xs btn-default` avec infobulle, comme dans les
  tableaux d'OPNsense (`opnsense_bootgrid.js`).

## [0.5.1] — 2026-12-03

### Ajouté

- **Option « Garder la note et les constats 90 jours »** (décochée par défaut, décision du propriétaire) : quand un
  rapport est supprimé, ici ou au bout de 7 jours sur le serveur public, Kashef garde sa note et la liste de ses
  constats (ni rapport ni configuration) 90 jours après l'analyse ; le rapport suivant s'ouvre alors sur l'évolution.
  Décochée, la suppression d'un rapport efface aussi ce résumé (`forget=1`). Demande Kashef 1.104.

## [0.5.0] — 2026-12-03

### Modifié

- **Plusieurs rapports, chacun le sien** (défaut signalé par le propriétaire) : un nouvel envoi écrasait le rapport
  précédent sur le pare-feu, perdait la trace de l'analyse précédente sur le serveur, et le bouton « Supprimer » ne
  disait pas ce qu'il supprimait. La page liste désormais les rapports (20 au plus), du plus récent au plus ancien :
  date d'envoi, identifiant, **état en couleur** (en attente gris, en cours bleu, terminé vert, échec rouge), note ; avec
  sur chaque ligne **Télécharger** et **Supprimer** (identifiant rappelé avant confirmation). Un PDF par analyse
  (`report-<id>.pdf`), l'état de 0.4.x est repris tel quel.
- Garder le rapport précédent permet à Kashef 1.103 d'ouvrir le suivant sur l'évolution (corrigés, apparus, note).

## [0.4.7] — 2026-12-03

### Corrigé

- **Ligne de version** : la ponctuation suit la langue (« Plugin version: » en anglais, « Version du greffon : » en
  français) ; l'espace avant les deux-points apparaissait en anglais, en allemand, en espagnol et en italien.

### Ajouté

- **Captures d'écran** prises par le banc `tools/captures.py` sur un OPNsense 26.7 réel, avec des données fictives
  seulement (réponses de l'API remplacées dans le navigateur par la copie de `tools/demo-config.xml`).

## [0.4.6] — 2026-12-03

### Modifié

- **Textes** : le greffon fonctionne avec le serveur public de Kashef. Les mentions d'un serveur Kashef
  auto-hébergé sont retirées de l'aide du champ serveur (cinq langues), de la description du paquet et de la
  documentation : le serveur Kashef n'est pas distribué.
- **Description du paquet** : journal des versions en anglais (« Plugin Changelog »), comme les autres greffons
  d'OPNsense.

## [0.4.5] — 2026-12-03

### Modifié

- **Conforme aux contrôles d'`opnsense/plugins`** : `make lint` et `make style` passent sans erreur ni avertissement
  sur OPNsense 26.7 (messages de validation terminés par un point, lignes de 120 caractères au plus, visibilité des
  constantes déclarée, plus de lambda nommée). Textes affichés inchangés (vérifié par empreinte).

## [0.4.4] — 2026-12-03

### Ajouté

- **Règles automatiques d'OPNsense jointes à la copie** (section `kashef_auto_rules`, visible à la relecture) : refus par
  défaut, anti-verrouillage, bogons, trafic du pare-feu lui-même… Absentes de `config.xml`, elles portent pourtant
  l'essentiel des lignes `filterlog` (constat sur un OPNsense 26.7 réel). Seuls leur libellé pf, l'action, les
  interfaces, le sens, la journalisation et la description sont lus dans `/tmp/rules.debug` ; aucune adresse, aucun
  port, aucune table. Kashef 1.102.0 les rend à Raqib (contrat 0.3.38).

## [0.4.3] — 2026-12-03

### Corrigé

- **Le paquet fonctionne** : `kashef.py` n'était pas exécutable dans le dépôt, donc pas non plus dans le paquet
  construit par `make package`. Chaque action du greffon (préparer, envoyer, demander une clé…) échouait alors par
  « Execute error ». Le script d'essai `tools/install-dev.sh` posait ce droit lui-même, ce qui masquait le défaut.
  Paquet construit et installé le 3 décembre 2026 sur OPNsense 26.7 (FreeBSD 15.1).

## [0.4.2] — 2026-12-02

### Sécurité

- **Nom d'hôte gardé sur le pare-feu** : la demande de clé d'API n'envoie plus le nom d'hôte quand la
  pseudonymisation de l'identité est active (le réglage par défaut) ; elle ne le joint que si l'utilisateur l'a
  désactivée, comme pour la configuration. Test : `tests/test_privacy.py`.

## [0.4.1] — 2026-12-02

### Corrigé

- **Version visible** : la page du greffon affiche sa version (« Version du greffon : os-kashef 0.4.1 »), le script
  d'installation d'essai l'annonce, et l'en-tête User-Agent la porte (`os-kashef/0.4.1`). Installé à la main, le
  greffon n'est pas un paquet : OPNsense ne le liste donc pas dans System › Firmware › Plugins ; il y apparaîtra une
  fois distribué en paquet. Une seule version pour le Makefile, la page et le script, vérifiée par
  `tests/test_version.py`.

## [0.4.0] — 2026-12-02

### Ajouté

- **Espagnol et italien** : la page du greffon suit aussi ces deux langues de l'interface d'OPNsense, et la langue du
  rapport propose « Español » et « Italiano » (rédigés par Kashef depuis sa version 1.91.0).

## [0.3.1] — 2026-12-02

### Modifié

- Rapport en allemand disponible : le serveur Kashef rédige en allemand depuis sa version 1.88.0 (la note de la
  0.3.0 annonçant un rapport encore en anglais ne vaut plus).

## [0.3.0] — 2026-12-02

### Ajouté

- **Demande de clé d'API depuis la page du greffon** : adresse de l'administrateur du pare-feu préremplie, nom,
  organisation, consentement. Kashef envoie un lien de confirmation à l'adresse ; après approbation par
  l'administrateur de Kashef, la page récupère la clé et l'enregistre elle-même dans les réglages. La clé ne
  s'affiche jamais et ne passe par aucun courriel ; le greffon garde un secret de suivi (fichier 0600) dont le
  serveur ne connaît que l'empreinte. Nécessite Kashef 1.86.0.
- **Page en allemand et en français** : les textes de la page et du formulaire suivent la langue de l'interface
  d'OPNsense (System > Settings > General), en anglais sinon.
- **Rapport en allemand** : choix « Deutsch » dans la langue du rapport (le serveur Kashef rédige en anglais tant
  que sa traduction allemande n'est pas publiée).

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
- Tests : nettoyage, refus d'une autre empreinte et du HTTP, parcours complet avec Kashef en HTTPS.
  Non encore essayé sur un OPNsense réel.
