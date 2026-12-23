# Guide — Kashef pour OPNsense

**Français** · [English](GUIDE.en.md)

## Obtenir une clé

![Page du greffon sans clé : réglages et formulaire de demande](captures/cle.png)

Sur https://kashef.convergent.tn/api-key, remplir le formulaire. Garder le lien personnel affiché : une fois la
demande approuvée, il montre la clé, une seule fois.

## Régler le greffon

**Rapports > Kashef audit** : coller la clé, choisir la langue du rapport, laisser « Pseudonymiser les noms » coché,
**Enregistrer**.

## Faire auditer la configuration

![Copie nettoyée à relire, avec son empreinte et ce qui a été retiré](captures/relecture.png)

1. **Préparer la copie**. La page affiche l'empreinte SHA-256, la liste de ce qui a été retiré ou remplacé, et la
   copie complète.
2. Lire la copie. Si quelque chose ne doit pas partir, ne pas envoyer.
3. Cocher « J'ai relu cette copie », puis **Envoyer à Kashef**.
4. Le rapport apparaît dans la liste **Rapports** : date d'envoi, identifiant, état en couleur (`en attente` gris,
   `en cours` bleu, `terminé` vert, `échec` rouge), puis note et lettre ; en général en moins d'une minute.
5. **Télécharger le rapport** sur sa ligne, l'ouvrir dans le navigateur.

Chaque envoi donne un nouveau rapport, sans effacer les précédents (20 au plus). Tant que le rapport précédent est
encore sur le serveur Kashef, le nouveau commence par l'**évolution depuis l'analyse précédente** : note en hausse
ou en baisse, constats corrigés, constats apparus. Le serveur public efface les rapports après 7 jours : pour comparer
au-delà, cocher **Garder la note et les constats 90 jours** (décoché par défaut). Seuls la note et la liste des
constats restent alors, 90 jours après l'analyse ; ni le rapport ni la configuration.

## Auditer aussi Zenarmor

Les politiques de Zenarmor ne sont pas dans la configuration d'OPNsense. Quand il est installé, la page propose
**Auditer aussi Zenarmor** (décoché par défaut ; aussi dans les réglages). Ensuite :

1. **Préparer la copie** montre une seconde zone, **Réglages de Zenarmor joints** : tout ce qui part de Zenarmor, une ligne
   par réglage, ce qui est propre à votre site d'abord, ses listes d'applications et de catégories à la fin.
2. Le rapport contient un chapitre Zenarmor : politiques, catégories dangereuses laissées passer, exceptions, interfaces.

Les noms d'utilisateurs, groupes et adresses MAC des politiques sont pseudonymisés comme le reste ; les noms des politiques
et des listes le sont avec **Pseudonymiser les descriptions**. Les sites et les réseaux restent : ils sont l'objet de l'audit.

## Analyser chaque changement

Cocher **Analyser chaque changement** (et, si souhaité, **Envoyer chaque rapport par courriel**), puis
**Enregistrer**. Dès lors :

1. Après chaque enregistrement de la configuration, le greffon attend que les enregistrements cessent (90 secondes),
   prépare la même copie expurgée qu'à la main et l'envoie sans redemander. Un enregistrement qui ne change rien
   n'envoie rien. Une vérification toutes les 15 minutes rattrape un changement fait hors de l'interface.
2. La note est comparée à celle de la **configuration gardée** (la dernière dont la note n'a pas baissé, ou celle
   que vous avez gardée).
3. Si le serveur Kashef a changé de version depuis, ou si la note baisse un autre jour, la configuration gardée est
   d'abord analysée de nouveau, sans courriel : les deux notes viennent ainsi du même serveur. Cette analyse compte dans
   la limite du jour et son rapport est supprimé aussitôt.
4. Si la note baisse, l'état du système (en haut de chaque page) affiche une alerte « Kashef ». La section **Analyse à
   chaque changement** de la page du greffon montre les notes avant et après, ce qui a changé (secrets masqués), et
   deux boutons :
   - **Garder le changement** : la configuration actuelle devient la référence ;
   - **Revenir à la configuration gardée** : **toute** la configuration gardée est restaurée (une nouvelle révision,
     visible dans Système > Configuration > Historique), puis tous les services sont rechargés. Tous les changements
     faits depuis sont annulés, ceux de la liste comme les autres.
4. Pour les règles de pare-feu et les alias, rien n'est actif avant le clic sur **Appliquer** : l'alerte arrive en
   général avant, ce qui laisse le temps de revenir en arrière sans avoir appliqué.

Avec **Auditer aussi Zenarmor**, un changement fait seulement dans Zenarmor ne lance pas d'analyse ; il est pris en compte au
changement suivant de la configuration. **Revenir à la configuration gardée** ne touche pas aux politiques de Zenarmor.

Avec une clé communautaire, le serveur public accepte 10 analyses par 24 heures : au-delà, le passage échoue et la
page le dit ; le suivant réessaie. Pour faire de la place, le greffon supprime ses propres analyses automatiques les
plus anciennes (jamais celles envoyées à la main).

## Préparer les journaux pour Raqib

![Ce que le pare-feu envoie ou non à Raqib, une ligne cochée](captures/journalisation.png)

![Avec un abonnement Zenarmor (pare-feu réel) : rien n'est grisé, tout est activé](captures/abonnement.png)

Pour les clients de Raqib seulement, une fois l'envoi des journaux réglé. Dans la section **Réglages recommandés par Kashef**, le groupe **Journalisation pour Raqib** liste
ce que le pare-feu envoie déjà et ce qu'il n'envoie pas.

1. Cocher les lignes voulues. Rien n'est coché d'avance.
2. Cliquer sur **Activer les lignes cochées** et confirmer. Les requêtes DNS demandent une seconde confirmation : elles
   montrent les sites visités par chaque personne, qui doit en être informée.
3. Le service concerné est rechargé. Redémarrer Suricata en mode IPS ou le résolveur DNS peut couper quelques secondes :
   choisir un moment calme.

**Annuler les changements faits ici** remet les réglages comme avant, sans toucher à ceux que vous avez changés vous-même
depuis. Il faut le privilège « Reporting: Kashef recommended settings ».

## Réglages Zenarmor recommandés (même section)

Quand Zenarmor est installé, le groupe **Zenarmor** de la même section montre ces réglages, et s'ils sont
activés. Ceux que la licence Zenarmor ne permet pas (gratuite ou expirée) sont grisés, avec la raison ; c'est Zenarmor
lui-même qui en juge.

- **Cloud Threat Intelligence** : Zenarmor interroge son nuage pour chaque nouveau site ; logiciels malveillants et
  hameçonnage sont reconnus dès leur apparition.
- **Bloquer QUIC (HTTP/3)** : l'inspection TLS ne déchiffre pas QUIC ; bloqué, les navigateurs passent en HTTPS sur TCP
  et les sites restent accessibles. Les politiques gérées depuis Zenconsole ne sont pas touchées : la page les compte,
  à modifier dans Zenconsole.
- **Bloquer les sites malveillants et d'hameçonnage** (Malware/Virus, Phishing) et **bloquer le DNS sur HTTPS**, qui
  contourne le filtrage DNS et les journaux DNS : sans abonnement.
- **Bloquer botnets, épidémies et logiciels espions** (catégories avancées) : avec un abonnement Zenarmor.
- **Envoyer les sessions Zenarmor à Raqib** : avec un abonnement Zenarmor, sur un pare-feu qui envoie déjà ses journaux
  à Raqib. Zenarmor envoie ses sessions à `127.0.0.1:5140` (UDP) ; le greffon écrit
  `/usr/local/etc/syslog-ng.conf.d/kashef-zenarmor.conf` (sauf si un relais écoute déjà sur ce port) pour les remettre
  dans le journal local, d'où elles partent vers Raqib. Données personnelles : confirmation séparée.

Cocher (avec des lignes de journalisation si besoin : un seul bouton), cliquer sur **Activer les lignes cochées** et confirmer : le changement passe par Zenarmor, comme sur ses propres
pages, et Zenarmor recharge ses politiques (quelques secondes). **Annuler les changements faits ici** remet ce qui a été
activé ici, sauf ce que vous avez changé vous-même depuis. Même privilège que la journalisation.

## Changements de règles proposés par Kashef

Section **Changements de règles proposés par Kashef**, avec son propre privilège (« Firewall: Kashef rule changes ») :
lire les audits ou activer la journalisation ne donne pas le droit de changer les règles.

1. **Récupérer les changements proposés** : le greffon demande à Kashef le plan de la dernière analyse de ce
   pare-feu. Seulement des réductions sur les règles du filtre (Pare-feu > Règles, celles qui ont un identifiant) :
   *désactiver* une règle jamais atteinte, *supprimer* une règle redondante ou déjà désactivée.
2. Chaque ligne est **revérifiée sur ce pare-feu** : la règle doit exister encore, avec la même action et la même
   interface. Sinon la ligne le dit (« a changé depuis l'analyse », « n'existe plus », « déjà fait ») et ne se coche pas.
   Une **règle de blocage active** n'est jamais retirée d'ici, même si l'analyse la juge inutile : ce jugement ne peut pas
   être refait sur le pare-feu, il revient à un humain.
3. Cocher, cliquer sur **Appliquer les changements cochés** et confirmer : une copie de la configuration est écrite dans
   `/conf/kashef/avant-<date>.xml` (lisible par root seul, les dix dernières gardées), les règles sont changées, la
   configuration enregistrée et le filtre rechargé.
4. **120 secondes pour confirmer** : vérifier que le trafic attendu passe toujours, puis **Garder les changements**.
   Sans réponse — page fermée, accès perdu —, un minuteur lancé sur le pare-feu restaure la copie et recharge le filtre.
   **Revenir en arrière maintenant** le fait tout de suite.
5. Après confirmation, **Remettre les règles modifiées ici** les remet telles qu'elles étaient (une copie est prise
   avant), sauf celles que vous avez changées vous-même depuis.

La restauration remet **toute** la configuration de l'instant de la copie : un autre changement fait pendant les
120 secondes est perdu aussi. Les copies de `System > Configuration > Backups` restent un second recours. Une clé
communautaire demandée depuis le greffon reçoit le plan ; une clé communautaire demandée ailleurs, non (403).

## Supprimer

![Rapports avec état, note et cases à cocher, deux lignes sélectionnées](captures/rapports.png)

Pour plusieurs rapports : cocher leurs lignes, ou la case de l'en-tête pour tous, puis la corbeille au bas du tableau.

**Supprimer le rapport**, sur la ligne du rapport choisi (l'identifiant est rappelé avant confirmation), efface cette
analyse sur le serveur Kashef et son PDF sur le pare-feu ; les autres rapports restent. Option décochée, la note et
les constats gardés de ce rapport sont effacés aussi.
