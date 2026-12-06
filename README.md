# Kashef pour OPNsense

**Français** · [English](README.en.md)

> Greffon OPNsense qui fait auditer la configuration du pare-feu par un serveur [Kashef](https://kashef.convergent.tn)
> sans livrer ses secrets : il prépare une copie nettoyée, vous la montre avec son empreinte SHA-256, ne l'envoie
> qu'après votre confirmation, puis rapporte le rapport d'audit sur le pare-feu. Pour les administrateurs OPNsense
> qui veulent un avis indépendant sur leurs règles et leur durcissement.

![Relecture de la copie nettoyée avant envoi](docs/captures/relecture.png)
Un rapport d'exemple est en ligne : https://kashef.convergent.tn/exemple

| | |
|---|---|
| Version | 0.8.0 |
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
| OPNsense | 24.7 ou plus récent | parcours complet essayé le 2 décembre 2026 sur un pare-feu de test (greffon 0.2.2) |
| Python | 3, celui d'OPNsense | bibliothèque standard seulement |
| Clé d'API Kashef | — | demandée depuis la page du greffon (lien de confirmation par courriel, puis approbation), ou https://kashef.convergent.tn/api-key |

## Installation

Le greffon n'est pas encore publié dans les dépôts OPNsense : il s'installe par le script d'essai, en root sur le
pare-feu, sans construire de paquet.

```sh
# sur le poste qui détient le dépôt
git archive --format=tar.gz -o os-kashef.tgz HEAD
scp os-kashef.tgz root@<pare-feu>:/root/
# sur le pare-feu (SSH ou option 8 de la console)
mkdir -p /root/os-kashef && tar xzf /root/os-kashef.tgz -C /root/os-kashef
sh /root/os-kashef/tools/install-dev.sh          # désinstaller : … install-dev.sh remove
```

Le script copie les fichiers, vide les caches du menu et des droits, et relance `configd` ; recharger ensuite
l'interface. Installé ainsi, le greffon n'apparaît pas dans **Système › Firmware › Extensions** : sa version se lit
sur sa page. Une fois l'installation faite, refermer l'accès SSH root s'il n'était ouvert que pour elle.

**Par paquet** (essayé le 3 décembre 2026 sur OPNsense 26.7, FreeBSD 15.1) : dans un arbre `opnsense/plugins`,
`make package` dans `security/kashef`, puis `pkg add work/pkg/os-kashef-0.8.0.pkg` sur le pare-feu. Installé ainsi,
le greffon apparaît dans **Système › Firmware › Extensions** et se retire par `pkg delete os-kashef`.

Détail et désinstallation : [docs/ADMINISTRATION.md](docs/ADMINISTRATION.md#installation).

## Configuration

| Option | Défaut | Effet |
|---|---|---|
| Serveur Kashef | `https://kashef.convergent.tn` | adresse HTTPS du serveur qui analyse la copie |
| Clé d'API | — | clé `rs_…` du serveur ; jamais envoyée dans la copie |
| Langue du rapport | anglais | anglais, français, allemand, espagnol, italien ou arabe |
| Pseudonymiser les noms | oui | hôtes, domaine, utilisateurs, courriels, contacts, adresses MAC |
| Pseudonymiser les descriptions | non | descriptions des règles et objets (rapport moins lisible) |

Référence complète : [docs/ADMINISTRATION.md](docs/ADMINISTRATION.md#configuration).

## Utilisation

1. **Rapports > Kashef audit** : **Demander une clé** (lien de confirmation par courriel, puis approbation par
   l'exploitant ; le greffon récupère et enregistre la clé seul), ou coller une clé `rs_…` reçue de Kashef
   Kashef ; enregistrer.
2. **Préparer la copie** : lire la copie nettoyée et la liste de ce qui a été retiré.
3. Cocher « J'ai relu cette copie », puis **Envoyer à Kashef**.
4. Le rapport s'ajoute à la liste **Rapports** (état en couleur) ; **Télécharger le rapport** sur sa ligne.
5. **Supprimer le rapport** sur la ligne choisie quand vous n'en avez plus besoin (sinon le serveur public l'efface
   après 7 jours). Les autres rapports restent ; gardé, le précédent sert à l'évolution affichée dans le suivant.

Guide pas à pas : [docs/GUIDE.md](docs/GUIDE.md).

## Captures

Prises par le banc `tools/captures.py` sur un OPNsense 26.7 réel, avec des données fictives seulement (détail dans
[docs/captures/README.md](docs/captures/README.md)).

| Demande de clé gratuite | Relecture de la copie | Liste des rapports |
|---|---|---|
| ![Demande de clé](docs/captures/cle.png) | ![Relecture](docs/captures/relecture.png) | ![Rapports](docs/captures/rapports.png) |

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
KASHEF_SRC=/chemin/vers/kashef python3 -m unittest discover -s tests   # avec l'essai de bout en bout
```

Les tests couvrent le nettoyage (secrets retirés, constats conservés, pseudonymes cohérents, refus des DTD),
l'envoi refusé pour une autre empreinte, le refus du HTTP, et un parcours complet contre un vrai serveur Kashef
lancé en local en HTTPS. Ils ne couvrent pas l'interface PHP sur un OPNsense réel.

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

BSD-2-Clause, celle du dépôt `opnsense/plugins` — texte complet dans [LICENSE](LICENSE).

## Auteur

Convergent Cloud Computing — contact@convergent.tn
