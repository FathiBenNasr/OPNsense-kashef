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
4. L'état passe de `queued` à `done` en général en moins d'une minute ; note et lettre s'affichent.
5. **Télécharger le rapport**, l'ouvrir dans le navigateur.

## Supprimer

**Supprimer le rapport** efface l'analyse sur le serveur Kashef et les fichiers locaux.
