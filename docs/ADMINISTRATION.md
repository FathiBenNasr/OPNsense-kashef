# Administration — Kashef pour OPNsense

**Français** · [English](ADMINISTRATION.en.md)

## Installation

Le greffon suit le format du dépôt `opnsense/plugins` (`security/kashef`). Tant qu'il n'y est pas publié :

```sh
# sur une machine de construction FreeBSD / OPNsense avec l'arbre opnsense/plugins
cp -R security/kashef /usr/plugins/security/
cd /usr/plugins/security/kashef
make package
# sur le pare-feu
pkg add os-kashef-0.5.1.pkg
```

Copier l'arbre par `git -c tar.umask=0022 archive` : un `git archive` simple pose les fichiers en 775, et le paquet
les installerait modifiables par le groupe `wheel`.

Après installation, la page **Rapports > Kashef audit** apparaît. Donner le privilège « Reporting: Kashef audit »
aux seuls administrateurs qui peuvent décider d'envoyer la configuration.

**Essai sans paquet** (pare-feu de test) : copier le dépôt sur le pare-feu, puis en root
`sh tools/install-dev.sh` ; retrait par `sh tools/install-dev.sh remove`.

**Désinstallation** : `pkg delete os-kashef`, puis supprimer `/var/db/kashef` (copie, état et rapport locaux). Les
réglages restent dans `config.xml` sous `OPNsense/kashef` jusqu'à leur suppression dans l'interface.

## Configuration

| Option (`OPNsense/kashef`) | Défaut | Effet |
|---|---|---|
| `server` | `https://kashef.convergent.tn` | serveur Kashef ; `https://` obligatoire, sans chemin |
| `apikey` | — | clé `rs_…` ; demandée depuis la page du greffon, ou sur https://kashef.convergent.tn/api-key |
| `language` | `en` | langue du rapport : `en`, `fr`, `ar` |
| `keep_summary` | `0` | garder note et constats 90 jours après suppression du rapport, pour l'évolution du rapport suivant |
| `identity` | `1` | pseudonymise hôtes, domaine, utilisateurs, courriels, contacts, adresses MAC |
| `descriptions` | `0` | pseudonymise aussi les descriptions des règles et objets |

Fichiers locaux, tous en `0600` dans `/var/db/kashef` (`0700`) :

| Fichier | Contenu | Durée de vie |
|---|---|---|
| `pending.xml` | la copie nettoyée en attente de relecture | supprimée à l'envoi |
| `state.json` | analyses envoyées (identifiant, date, état, note), 20 au plus | ligne par ligne, à « Supprimer le rapport » |
| `report-<id>.pdf` | le rapport de chaque analyse (PDF) | à « Supprimer le rapport » sur sa ligne |

Actions `configd` : `kashef prepare`, `kashef send <sha256>`, `kashef status`, `kashef delete <id>`.

## Exploitation

Rien ne tourne en arrière-plan : chaque action part d'un clic. L'état de la dernière analyse est dans
`/var/db/kashef/state.json` ; le journal système d'OPNsense garde les messages `configd` (« Kashef: … »). Une seule
analyse est suivie à la fois : en préparer une nouvelle remplace la copie en attente.

## Mise à jour

`pkg upgrade os-kashef` (ou via **Système > Firmware > Greffons** une fois publié). Les réglages sont conservés ; une
copie en attente (`pending.xml`) doit être préparée à nouveau.

## Serveur public : limites

Clé gratuite, approuvée à la main ; 10 analyses par 24 heures ; 5 Mo par copie ; rapports effacés après 7 jours ou
aussitôt par « Supprimer le rapport ». Avis de confidentialité : https://kashef.convergent.tn/privacy

## Dépannage

| Symptôme | Cause probable | Remède |
|---|---|---|
| « no valid API key in the settings » | clé absente ou mal copiée | recoller la clé `rs_…`, enregistrer |
| « the Kashef server must be an https:// address » | adresse en `http://` | utiliser `https://` |
| « server answered 401 » | clé révoquée ou d'un autre serveur | demander une nouvelle clé |
| « server answered 429 » | quota du jour atteint | réessayer le lendemain |
| « server answered 413 » | copie trop grande (plus de 5 Mo) | retirer des données volumineuses (Zenarmor, journaux) |
| « the prepared copy changed since it was reviewed » | la copie a été préparée à nouveau ou la configuration a changé | préparer, relire, renvoyer |
| erreur de certificat | le pare-feu ne fait pas confiance au certificat du serveur | vérifier l'heure du pare-feu et la chaîne de certification du serveur |

## Contrôles avant soumission à OPNsense

Essayés le 3 décembre 2026 sur OPNsense 26.7 (FreeBSD 15.1), greffon 0.4.5 : tous propres.

```sh
# sur une machine OPNsense de construction : arbres plugins et core côte à côte
fetch -o plugins.tgz https://codeload.github.com/opnsense/plugins/tar.gz/refs/heads/stable/26.7
fetch -o core.tgz https://codeload.github.com/opnsense/core/tar.gz/refs/heads/stable/26.7
tar xzf plugins.tgz && mv plugins-stable-26.7 plugins && tar xzf core.tgz && mv core-stable-26.7 core
pkg install py313-pycodestyle php85-phar php85-tokenizer php85-xmlwriter   # phpcs : phar officiel PHP_CodeSniffer
# depuis le dépôt du greffon :  git -c tar.umask=0022 archive HEAD security/kashef | ssh … "cd plugins && tar xf -"
cd plugins/security/kashef && make lint && make style && make package
```

Parcours vérifié ensuite : `pkg add`, préparer (règles automatiques jointes), envoyer, statut `done`, rapport PDF
récupéré, suppression ; puis `pkg delete os-kashef` et réinstallation.
