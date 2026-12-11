# Sécurité — Kashef pour OPNsense

**Français** · [English](SECURITE.en.md)

## Qui peut faire quoi

| Acteur | Peut | Ne peut pas |
|---|---|---|
| Utilisateur avec « Reporting: Kashef audit » | préparer, relire, envoyer, télécharger, supprimer | envoyer une copie autre que celle relue |
| Autre utilisateur de l'interface | rien sur cette page | — |
| Serveur Kashef | recevoir la copie nettoyée, renvoyer état et rapport | joindre le pare-feu (aucun port ouvert, aucun rappel) |

## Points d'entrée

| Point d'entrée | Authentification | Contrôle |
|---|---|---|
| `/ui/kashef/` | session OPNsense + privilège | ACL `page-reporting-kashef` |
| `/api/kashef/service/prepare`, `send`, `delete` | session ou clé d'API OPNsense + privilège | POST exigé ; `send` exige `reviewed=1` et un SHA-256 de 64 caractères hexadécimaux |
| `/api/kashef/service/status`, `report` | idem | `report` : pièce jointe, `Content-Security-Policy: sandbox`, `nosniff` |
| `/api/kashef/service/watchstate`, `keep`, `revert` | session ou clé d'API OPNsense + privilège | `keep` et `revert` : POST et `confirm=1` ; `revert` refusé sans alerte en cours, et ne restaure que la copie locale `/var/db/kashef/baseline.xml` (0600), jamais rien venu du serveur |
| `/api/kashef/visibility/get`, `apply`, `undo` | session ou clé d'API OPNsense + privilège distinct « Reporting: Kashef recommended settings » | `apply` et `undo` : POST et `confirm=1`, refusés en lecture seule ; `personal=1` de plus pour le DNS ; liste fixe de réglages (`Visibility::ITEMS`), aucune valeur reçue n'est écrite ; refus si le pare-feu n'est pas client de Raqib |
| `/api/kashef/zenarmor/get`, `apply`, `undo` | session ou clé d'API OPNsense + même privilège « Reporting: Kashef recommended settings » | `apply` et `undo` : POST et `confirm=1`, refusés en lecture seule ; liste fixe (`ZenarmorFix::ITEMS` : `cti`, `quic`, `security`, `doh`, `advanced`, `stream`) ; `advanced` et `stream` seulement si la vérification de licence de Zenarmor (`LicenseUtils::checkLimits`) l'accepte, `stream` seulement pour un client de Raqib et avec `personal=1` ; relais syslog-ng au contenu fixe, en écoute sur la boucle locale seulement, aucune valeur reçue n'est écrite ; changements faits par les classes de Zenarmor, jamais en écrivant sa base ; politiques gérées par Zenconsole laissées telles quelles ; l'annulation ne touche que ce qui est encore dans l'état laissé par `apply` |
| `configd kashef *` | root local | paramètre unique validé (SHA-256) |

## Données personnelles et secrets

- **Secrets retirés avant toute écriture** : empreintes de mots de passe, graines OTP, clés d'API (sous-arbre
  `apikeys`), clés privées (`prv`, `privkey`), clés pré-partagées, secrets RADIUS / LDAP / SNMP / DNS dynamique, clés
  OpenVPN, et la clé du greffon. Communautés `public` / `private` conservées : ce sont des constats.
- **Données personnelles** : noms d'utilisateurs, courriels, contacts, adresses MAC et noms d'hôtes pseudonymisés par
  défaut ; une adresse de courriel est remplacée dans tout champ, descriptions comprises. Les adresses IP et les
  descriptions restent (descriptions pseudonymisables).
- **Zenarmor** (option décochée par défaut) : sa base `settings.db` contient un mot de passe de messagerie, des clés d'API et
  des utilisateurs. Elle est lue sans être modifiée et n'est jamais envoyée : une base neuve reçoit une liste fixe de tables
  et de colonnes (`ZEN_TABLES`), sans les politiques supprimées ni les listes inutilisées. Une base illisible fait échouer la
  préparation. Un site bloqué par adresse complète part sans ce qui suit le `?`.
- **Règles automatiques** (`/tmp/rules.debug`) : seuls le libellé pf, l'action, les interfaces, le sens, la
  journalisation et la description sont joints — jamais une adresse, un port ou une table. Leurs descriptions suivent
  le réglage de pseudonymisation des descriptions ; au plus 2 000 règles.
- **Transport** : HTTPS avec vérification du certificat (contexte par défaut de Python), `https://` imposé ; rien
  d'autre ne sort (pas de télémétrie, pas de mise à jour automatique).
- **XML** : refus des DTD et entités (attaques par expansion d'entités).
- **Côté serveur public** : copie analysée puis non conservée, rapport effacé après 7 jours ou à la demande, clé
  isolée dans son propre locataire. https://kashef.convergent.tn/privacy

## Revue du 11 décembre 2026 (0.11.0 → 0.11.1)

Revue adverse des réglages appliqués par le greffon (Zenarmor et journalisation), menée en lecture seule puis vérifiée
sur stargate. Corrigé : les données d'annulation Zenarmor étaient lues avant le verrou de la configuration ; deux
administrateurs appliquant en même temps pouvaient en perdre une partie, et l'annulation aurait laissé un réglage en
place. Elles sont désormais lues, fusionnées et écrites sous le verrou, sans révision quand rien ne change. Vérifié
sains : privilèges (lecture des audits sans droit de modifier), POST et jeton CSRF, liste fixe d'éléments, confirmation
séparée des données personnelles exigée côté serveur, licence jugée par Zenarmor et échec fermé, identifiants convertis
en entiers avant la requête de Zenarmor, données d'annulation traitées comme des données (seules les politiques locales
encore bloquées sont rouvertes), relais syslog-ng au contenu fixe, en boucle locale, écrit de façon atomique en 0644,
textes de la page insérés comme texte. Reste : un processus local peut écrire dans le relais (127.0.0.1:5140) des lignes
marquées « zenarmor » ; il le peut déjà dans `/var/run/log` sous n'importe quel nom, la capacité n'est pas nouvelle.

## Risques résiduels

- **Analyse à chaque changement** (option décochée par défaut) : la copie expurgée part sans relecture à chaque
  changement. C'est le seul cas où une copie quitte le pare-feu sans confirmation ; il faut l'avoir coché. Un serveur
  Kashef compromis ne peut rien faire écrire sur le pare-feu : au pire, il annonce une fausse baisse et pousse
  l'administrateur à revenir à sa propre configuration gardée. Le courriel ne part qu'à l'adresse de la clé (vérifiée
  côté serveur), jamais à une adresse fournie par le greffon.
- Un nom d'élément inconnu porteur d'un secret (greffon tiers) passerait : la copie est montrée pour cette raison.
- Le plan d'adressage IP part tel quel.
- Le rapport contient la topologie analysée : à traiter comme document confidentiel.
- **Dépôt de paquets** : l'ajouter, c'est faire confiance à notre clé de signature, car un paquet s'installe en root. Sa
  priorité est inférieure à celle d'OPNsense et sa clé privée n'est ni sur un pare-feu ni dans les fichiers du serveur web
  ([décision 0002](adr/0002-depot-de-paquets.md)).
