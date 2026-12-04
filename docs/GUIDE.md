# Guide — Kashef pour OPNsense

**Français** · [English](GUIDE.en.md)

## Obtenir une clé

Sur https://kashef.convergent.tn/api-key, remplir le formulaire. Garder le lien personnel affiché : une fois la
demande approuvée, il montre la clé, une seule fois.

## Régler le greffon

**Rapports > Kashef audit** : coller la clé, choisir la langue du rapport, laisser « Pseudonymiser les noms » coché,
**Enregistrer**.

## Faire auditer la configuration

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

## Analyser chaque changement

Cocher **Analyser chaque changement** (et, si souhaité, **Envoyer chaque rapport par courriel**), puis
**Enregistrer**. Dès lors :

1. Après chaque enregistrement de la configuration, le greffon attend que les enregistrements cessent (90 secondes),
   prépare la même copie expurgée qu'à la main et l'envoie sans redemander. Un enregistrement qui ne change rien
   n'envoie rien. Une vérification toutes les 15 minutes rattrape un changement fait hors de l'interface.
2. La note est comparée à celle de la **configuration gardée** (la dernière dont la note n'a pas baissé, ou celle
   que vous avez gardée).
3. Si elle baisse, l'état du système (en haut de chaque page) affiche une alerte « Kashef ». La section **Analyse à
   chaque changement** de la page du greffon montre les notes avant et après, ce qui a changé (secrets masqués), et
   deux boutons :
   - **Garder le changement** : la configuration actuelle devient la référence ;
   - **Revenir à la configuration gardée** : **toute** la configuration gardée est restaurée (une nouvelle révision,
     visible dans Système > Configuration > Historique), puis tous les services sont rechargés. Tous les changements
     faits depuis sont annulés, ceux de la liste comme les autres.
4. Pour les règles de pare-feu et les alias, rien n'est actif avant le clic sur **Appliquer** : l'alerte arrive en
   général avant, ce qui laisse le temps de revenir en arrière sans avoir appliqué.

Avec une clé communautaire, le serveur public accepte 10 analyses par 24 heures : au-delà, le passage échoue et la
page le dit ; le suivant réessaie. Pour faire de la place, le greffon supprime ses propres analyses automatiques les
plus anciennes (jamais celles envoyées à la main).

## Supprimer

**Supprimer le rapport**, sur la ligne du rapport choisi (l'identifiant est rappelé avant confirmation), efface cette
analyse sur le serveur Kashef et son PDF sur le pare-feu ; les autres rapports restent. Option décochée, la note et
les constats gardés de ce rapport sont effacés aussi.
