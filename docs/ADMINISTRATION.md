# Administration — Kashef pour OPNsense

**Français** · [English](ADMINISTRATION.en.md)

## Installation

Le greffon vient de notre propre dépôt de paquets, signé. Le paquet est construit pour **OPNsense 26.7, amd64**. En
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

OPNsense ne prend pas en charge les dépôts ajoutés à la main : en cas de problème de mise à jour du pare-feu, désactiver
d'abord le nôtre (`enabled: no` dans `convergent.conf`).

**Construire le paquet soi-même** : le greffon suit le format du dépôt `opnsense/plugins` (`security/kashef`).

```sh
# sur une machine de construction FreeBSD / OPNsense avec l'arbre opnsense/plugins
cp -R security/kashef /usr/plugins/security/
cd /usr/plugins/security/kashef
make package
# sur le pare-feu
pkg add os-kashef-0.9.0.pkg
```

Copier l'arbre par `git -c tar.umask=0022 archive` : un `git archive` simple pose les fichiers en 775, et le paquet
les installerait modifiables par le groupe `wheel`.

Après installation, la page **Rapports > Kashef audit** apparaît. Donner le privilège « Reporting: Kashef audit »
aux seuls administrateurs qui peuvent décider d'envoyer la configuration.

**Essai sans paquet** (pare-feu de test) : copier le dépôt sur le pare-feu, puis en root
`sh tools/install-dev.sh` ; retrait par `sh tools/install-dev.sh remove`.

**Désinstallation** : retirer os-kashef dans **Système › Firmware › Extensions**, puis `/usr/local/etc/pkg/repos/convergent.conf` et
`/usr/local/etc/pkg/fingerprints/Convergent`, puis supprimer `/var/db/kashef` (copie, état et rapport locaux). Les
réglages restent dans `config.xml` sous `OPNsense/kashef` jusqu'à leur suppression dans l'interface.

## Configuration

| Option (`OPNsense/kashef`) | Défaut | Effet |
|---|---|---|
| `server` | `https://kashef.convergent.tn` | serveur Kashef ; `https://` obligatoire, sans chemin |
| `apikey` | — | clé `rs_…` ; demandée depuis la page du greffon, ou sur https://kashef.convergent.tn/api-key |
| `language` | `en` | langue du rapport : `en`, `fr`, `de`, `es`, `it`, `ar` |
| `keep_summary` | `0` | garder note et constats 90 jours après suppression du rapport, pour l'évolution du rapport suivant |
| `identity` | `1` | pseudonymise hôtes, domaine, utilisateurs, courriels, contacts, adresses MAC |
| `descriptions` | `0` | pseudonymise aussi les descriptions des règles et objets |
| `zenarmor` | `0` | joint les politiques de Zenarmor, s'il est installé |

Fichiers locaux, tous en `0600` dans `/var/db/kashef` (`0700`) :

| Fichier | Contenu | Durée de vie |
|---|---|---|
| `pending.xml` | la copie nettoyée en attente de relecture | supprimée à l'envoi |
| `state.json` | analyses envoyées (identifiant, date, état, note), 20 au plus | ligne par ligne, à « Supprimer le rapport » |
| `report-<id>.pdf` | le rapport de chaque analyse (PDF) | à « Supprimer le rapport » sur sa ligne |

Actions `configd` : `kashef prepare`, `kashef send <sha256>`, `kashef status`, `kashef delete <id>`.

## Exploitation

Chaque action part d'un clic, sauf si l'option « Analyser chaque changement » est cochée : une analyse part alors après
chaque enregistrement de la configuration, avec une vérification toutes les 15 minutes. L'état de la dernière analyse est dans
`/var/db/kashef/state.json` ; le journal système d'OPNsense garde les messages `configd` (« Kashef: … »). Une seule
analyse est suivie à la fois : en préparer une nouvelle remplace la copie en attente.

### Inscription à Raqib (0.13.0)

La section **Inscription à Raqib** de la page envoie les journaux du pare-feu à Raqib sans copier aucun fichier :
1. **Demander l'inscription** crée une clé sur le pare-feu et envoie une demande de certificat avec la clé Kashef des
   réglages (champ **Serveur Raqib**, `https://raqib.convergent.tn` par défaut).
2. La page affiche le nom du certificat et l'**empreinte de la clé** : communiquez-la à l'administrateur de Raqib, qui
   l'approuve dans Raqib après l'avoir comparée.
3. La page vérifie chaque minute. Une fois le certificat signé, elle installe l'autorité de Raqib, le certificat et la
   destination syslog TLS (`raqib-collect.convergent.tn:6514`, RFC 5424, niveau info et plus, toutes les applications).
   Elle recharge ensuite le magasin de confiance et syslog.

Un pare-feu qui envoie déjà ses journaux à Raqib (destination TLS active, certificat émis par Raqib) est reconnu :
la section affiche « Déjà inscrit » avec le nom du certificat et sa date de fin, et ne propose pas de nouvelle demande.

**Recommencer** oublie la demande et la clé créée pour elle ; ce qui est déjà installé reste. La journalisation des
règles se règle dans la section « Réglages recommandés par Kashef ».

## Mise à jour

**Système › Firmware**, avec les mises à jour d'OPNsense. Les réglages sont conservés ; une
copie en attente (`pending.xml`) doit être préparée à nouveau.

## Serveur public : limites

Clé gratuite, approuvée à la main ; 10 analyses par 24 heures ; 5 Mo par copie ; rapports effacés après 7 jours ou
aussitôt par « Supprimer le rapport ». Avis de confidentialité : https://kashef.convergent.tn/privacy

## Dépannage

| Symptôme | Cause probable | Remède |
|---|---|---|
| « no valid API key in the settings » | clé absente ou mal copiée | recoller la clé `rs_…`, enregistrer |
| « the Kashef server must be an https:// address » | adresse en `http://` | utiliser `https://` |
| « server answered 401 » | clé révoquée ou inconnue | demander une nouvelle clé |
| « server answered 429 » | quota du jour atteint | réessayer le lendemain |
| « server answered 413 » | copie trop grande (plus de 5 Mo) | retirer des données volumineuses (Zenarmor, journaux) |
| « Zenarmor settings could not be read » | base de Zenarmor occupée ou d'une forme inconnue | réessayer, ou décocher « Auditer aussi Zenarmor » |
| « the prepared copy changed since it was reviewed » | la copie a été préparée à nouveau ou la configuration a changé | préparer, relire, renvoyer |
| erreur de certificat | le pare-feu ne fait pas confiance au certificat du serveur | vérifier l'heure du pare-feu et la chaîne de certification du serveur |

## Publier une version dans le dépôt de paquets

1. Construire le paquet depuis l'étiquette de la version (contrôles ci-dessous), puis, sur la machine de construction :
   `mkdir -p r/All && cp os-kashef-*.pkg r/All/ && pkg repo r`. Copier `r` sur le serveur de publication.
2. Signer ; la clé sort de Vault par un tube, jamais par un fichier. Le dossier de sortie ne doit pas exister :

   ```sh
   vault kv get -field=private_key <chemin-de-la-clé> | python3 tools/pkgrepo.py sign r "dist/opnsense/FreeBSD:15:amd64"
   ```

3. Mettre en ligne : `sh tools/publish-repo.sh <dossier web>` (vérifie d'abord, puis copie les paquets avant les catalogues).

**Clé compromise** : créer une nouvelle clé, publier la nouvelle empreinte, et demander à chaque administrateur de
déplacer l'ancienne de `trusted` vers `revoked` : `pkg` refuse alors tout catalogue signé par elle.

## Contrôles avant publication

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
