# Kashef pour OPNsense

**Français** · [English](README.en.md)

> Greffon OPNsense qui fait auditer la configuration du pare-feu par notre serveur [Kashef](https://kashef.convergent.tn)
> sans livrer ses secrets : il prépare une copie nettoyée, vous la montre avec son empreinte SHA-256, ne l'envoie
> qu'après votre confirmation, puis rapporte le rapport d'audit sur le pare-feu. Pour les administrateurs OPNsense
> qui veulent un avis indépendant sur leurs règles et leur durcissement.

![Relecture de la copie nettoyée avant envoi](docs/captures/relecture.png)
Un rapport d'exemple est en ligne : https://kashef.convergent.tn/exemple

| | |
|---|---|
| Version | 0.12.1 |
| Profil | greffon |
| Logiciel parent | OPNsense |
| Licence | BSD-2-Clause |
| Dépôt de référence | `git.convergent.tn/fbennasr/OPNsense-kashef` |

## Fonctionnalités

- Copie de la configuration **sans aucun secret** : empreintes de mots de passe, clés pré-partagées et privées, clés
  d'API, graines OTP, secrets RADIUS, LDAP, SNMP, DNS dynamique, et la clé d'API du greffon lui-même.
- **Pseudonymisation** au choix : noms d'hôte, de domaine, d'utilisateurs, courriels, adresses MAC (et descriptions).
  Les constats de Kashef restent identiques, vérifié sur la configuration d'essai.
- **Règles automatiques jointes** (section `kashef_auto_rules`, visible dans la copie relue) : refus par défaut,
  anti-verrouillage, bogons… lues dans `/tmp/rules.debug`, avec leur seul libellé pf, action, interfaces, sens et
  description. Un collecteur de journaux (Raqib) peut ainsi rattacher leurs lignes `filterlog`.
- **Réglages recommandés par Kashef**, activés ligne par ligne et annulables : journalisation vers Raqib (Suricata,
  CrowdSec, refus par défaut, règles muettes, requêtes DNS), et pour Zenarmor le renseignement sur les menaces, le
  blocage de QUIC, des sites malveillants et d'hameçonnage, du DNS sur HTTPS, des catégories avancées et l'envoi des
  sessions à Raqib. Ce que la licence Zenarmor ne permet pas est grisé, avec la raison.
- **Changements de règles proposés par Kashef** (privilège distinct) : désactiver une règle jamais atteinte, supprimer
  une règle redondante ou déjà désactivée — rien d'autre. Chaque règle est revérifiée sur le pare-feu, une copie de
  la configuration est prise, et sans confirmation dans les 120 secondes elle revient d'elle-même, même si la page a
  perdu le pare-feu. Les règles changées restent remises d'un clic.
- **Zenarmor audité aussi** (option, proposée quand il est installé) : ses politiques sont jointes à la copie et montrées
  avant l'envoi ; jamais ses mots de passe, ses clés d'API, ses utilisateurs ni ses rapports de trafic.
- **Rien ne part sans vous** : la copie exacte s'affiche avec son SHA-256 ; l'envoi exige votre confirmation et
  n'accepte que la copie de cette empreinte.
- Rapport d'audit **rapporté sur le pare-feu** (anglais, français, allemand, espagnol, italien ou arabe), téléchargeable ; note, lettre, alertes.
- **Analyse à chaque changement** (option, décochée par défaut) : après chaque enregistrement de la configuration
  (et toutes les 15 minutes au cas où), la copie expurgée part sans nouvelle confirmation et sa note est comparée à
  celle de la configuration gardée. Si elle baisse, une alerte s'affiche dans l'état du système de chaque page, avec
  ce qui a changé (secrets masqués) et deux boutons : **Garder le changement** ou **Revenir à la configuration
  gardée** (toute la configuration, puis rechargement des services). Pour les règles et les alias, l'alerte arrive
  en général avant le clic sur **Appliquer**. Le rapport peut aussi partir par courriel à l'adresse de la clé.
- **Suppression immédiate** du rapport sur le serveur Kashef et sur le pare-feu, d'un clic.
- Fonctionne avec le serveur public de Kashef (clé gratuite, demandée depuis la page du greffon et approuvée à la main).
- Page en anglais, français, allemand, espagnol ou italien selon la langue de l'interface d'OPNsense.

## Prérequis

| Composant | Version | Remarque |
|---|---|---|
| OPNsense | 26.7 (édition communautaire), amd64 | version pour laquelle le paquet est construit et essayé |
| OPNsense Business Edition | 26.10, amd64 | bâtie sur la 26.7 (26.10.1 : 26.7.10), même base FreeBSD 15 : même paquet ; pas encore essayée sur un pare-feu réel |
| Python | 3, celui d'OPNsense | bibliothèque standard seulement |
| Clé d'API Kashef | — | demandée depuis la page du greffon (lien de confirmation par courriel, puis approbation), ou https://kashef.convergent.tn/api-key |

## Installation

Le greffon vient de notre propre dépôt de paquets, signé. Le paquet est construit pour **OPNsense 26.7, amd64**, et vaut aussi pour la **Business Edition 26.10**, bâtie sur la 26.7. En
root sur le pare-feu (SSH ou option 8 de la console) :

```sh
mkdir -p /usr/local/etc/pkg/fingerprints/Convergent/trusted /usr/local/etc/pkg/fingerprints/Convergent/revoked
fetch -o /usr/local/etc/pkg/fingerprints/Convergent/trusted/convergent https://pkg.convergent.tn/opnsense/convergent.fingerprint
cat /usr/local/etc/pkg/fingerprints/Convergent/trusted/convergent
fetch -o /usr/local/etc/pkg/repos/convergent.conf https://pkg.convergent.tn/opnsense/convergent.conf
pkg update -r Convergent
```

Avant `pkg update`, comparer l'empreinte affichée par `cat` à celle-ci ; si elle diffère, s'arrêter et nous écrire :

```text
86a202eacd56b1bd6031b9d25eceefd29164bfee0df5d3f7eb524512fbc5af9b
```

Mettre d'abord OPNsense à jour (**Système › Firmware › État**, « Vérifier les mises à jour ») : si son cœur est en retard,
il peut refuser d'installer tout greffon, avec le message « Installation out of date ».

Puis, dans l'interface : **Système › Firmware › Extensions**, cliquer sur « Click to view the community plugins » et
installer **os-kashef** (ou, en ligne de commande, `configctl firmware install os-kashef`). Ne pas l'installer par
`pkg install` : OPNsense ne l'inscrirait pas dans sa configuration et l'afficherait « misconfigured ». C'est déjà fait ?
Au même endroit : **Resolve plugin conflicts › Reset all local conflicts**.

Le greffon se retire au même endroit. Refermer
l'accès SSH root s'il n'était ouvert que pour l'installation.

Détail et désinstallation : [docs/ADMINISTRATION.md](docs/ADMINISTRATION.md#installation).

## Configuration

| Option | Défaut | Effet |
|---|---|---|
| Serveur Kashef | `https://kashef.convergent.tn` | adresse HTTPS du serveur qui analyse la copie |
| Clé d'API | — | clé `rs_…` du serveur ; jamais envoyée dans la copie |
| Langue du rapport | anglais | anglais, français, allemand, espagnol, italien ou arabe |
| Pseudonymiser les noms | oui | hôtes, domaine, utilisateurs, courriels, contacts, adresses MAC |
| Pseudonymiser les descriptions | non | descriptions des règles et objets (rapport moins lisible) |
| Auditer aussi Zenarmor | non | joint ses politiques à la copie ; visible seulement si Zenarmor est installé |

Référence complète : [docs/ADMINISTRATION.md](docs/ADMINISTRATION.md#configuration).

## Utilisation

1. **Rapports > Kashef audit** : **Demander une clé** (lien de confirmation par courriel, puis approbation par
   l'exploitant ; le greffon récupère et enregistre la clé seul), ou coller une clé `rs_…` reçue de
   Kashef ; enregistrer.
2. **Préparer la copie** : lire la copie nettoyée et la liste de ce qui a été retiré.
3. Cocher « J'ai relu cette copie », puis **Envoyer à Kashef**.
4. Le rapport s'ajoute à la liste **Rapports** (état en couleur) ; **Télécharger le rapport** sur sa ligne.
5. **Supprimer le rapport** sur la ligne choisie quand vous n'en avez plus besoin (sinon le serveur public l'efface
   après 7 jours). Les autres rapports restent ; gardé, le précédent sert à l'évolution affichée dans le suivant.

Guide pas à pas : [docs/GUIDE.md](docs/GUIDE.md).

## Captures

Prises par le banc `tools/captures.py` sur un OPNsense 26.7 réel, avec des données fictives seulement, sauf la
dernière (détail dans [docs/captures/README.md](docs/captures/README.md)).

| Demande de clé gratuite | Relecture de la copie | Liste des rapports |
|---|---|---|
| ![Demande de clé](docs/captures/cle.png) | ![Relecture](docs/captures/relecture.png) | ![Rapports](docs/captures/rapports.png) |

| Réglages recommandés, licence gratuite | Les mêmes avec un abonnement Zenarmor (pare-feu réel) |
|---|---|
| ![Réglages recommandés, deux lignes grisées faute de licence](docs/captures/journalisation.png) | ![Réglages recommandés avec abonnement : tout activé](docs/captures/abonnement.png) |

## Architecture

L'interface (PHP, MVC d'OPNsense) appelle par `configd` un script Python qui nettoie, envoie, suit et supprime. Le
serveur Kashef reçoit la copie par son API REST (`/api/v1/analyses`).

```mermaid
flowchart LR
    admin([Administrateur]) -->|interface web| ui[Page Kashef audit]
    ui -->|configd| script[kashef.py]
    script -->|lit| conf[(/conf/config.xml)]
    script -->|copie nettoyée, HTTPS + clé| kashef[(Serveur Kashef)]
    kashef -->|rapport PDF| script
```

Détail : [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Sécurité

Seuls les utilisateurs ayant le privilège « Reporting: Kashef audit » voient la page. Le script n'envoie que la
copie dont l'administrateur a vu le SHA-256, en HTTPS avec vérification du certificat ; le rapport téléchargé est
servi en pièce jointe, sous une politique `sandbox` : il ne s'exécute jamais dans l'origine de l'interface du
pare-feu. Détail : [docs/SECURITE.md](docs/SECURITE.md). Signaler une vulnérabilité : [SECURITY.md](SECURITY.md).

## Tests

```sh
python3 -m unittest discover -s tests
phpunit --no-configuration tests/VisibilityTest.php
phpunit --no-configuration tests/ZenarmorFixTest.php
```

Les tests couvrent le nettoyage (secrets retirés, constats conservés, pseudonymes cohérents, refus des DTD),
l'envoi refusé pour une autre empreinte et le refus du HTTP. Les essais qui dialoguent avec Kashef ne tournent que chez
nous et sont sautés ailleurs. Aucun essai ne couvre l'interface PHP sur un OPNsense réel.

## Dépannage

| Symptôme | Cause probable | Remède |
|---|---|---|
| « no valid API key » | clé absente ou mal copiée | recoller la clé `rs_…`, enregistrer |
| « server answered 429 » | quota du jour atteint (10 analyses) | réessayer demain |
| « the prepared copy changed » | la configuration a changé depuis la préparation | préparer et relire à nouveau |

Plus de cas : [docs/ADMINISTRATION.md](docs/ADMINISTRATION.md#dépannage).

## Documentation

| Document | Pour qui |
|---|---|
| [Guide d'utilisation](docs/GUIDE.md) · [English](docs/GUIDE.en.md) | utilisateurs |
| [Administration](docs/ADMINISTRATION.md) · [English](docs/ADMINISTRATION.en.md) | administrateurs, exploitation |
| [Architecture](docs/ARCHITECTURE.md) | développeurs |
| [Sécurité](docs/SECURITE.md) | responsable sécurité, DPO |
| [Décisions d'architecture](docs/adr/) | développeurs |

## Historique

Les changements de chaque version : [CHANGELOG.md](CHANGELOG.md).

## Licence

BSD-2-Clause, celle des greffons OPNsense — texte complet dans [LICENSE](LICENSE).

## Auteur

Convergent Cloud Computing — contact@convergent.tn
