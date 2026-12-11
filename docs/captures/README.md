# Captures — Kashef pour OPNsense

Engendrées par le banc navigateur `tools/captures.py` sur un OPNsense 26.7 réel où le greffon est installé, jamais
prises à la main. **Données fictives seulement** : les réponses de l'API du greffon (`info`, `prepare`, `status`, `visibility`, `zenarmor`) sont
remplacées dans le navigateur par la copie nettoyée de `tools/demo-config.xml` (configuration fictive des tests),
calculée par la fonction `sanitise()` du greffon lui-même ; le nom du pare-feu devient `firewall.example.lan`.
La configuration réelle n'atteint jamais le navigateur, et aucun envoi n'est possible depuis le banc.

| Image | Ce qu'elle montre |
|---|---|
| `cle.png` | page **Rapports > Kashef audit** sans clé : réglages et demande de clé gratuite |
| `relecture.png` | copie nettoyée prête à relire : SHA-256, éléments retirés ou remplacés, texte exact de la copie |
| `rapports.png` | liste des rapports : date d'envoi, identifiant, état en couleur, note, téléchargement, cases à cocher et suppression de la sélection |
| `journalisation.png` | section **Réglages recommandés par Kashef** seule : journalisation pour Raqib et groupe Zenarmor (une ligne cochée dans chacun ; catégories avancées et sessions grisées, faute de licence) ; le banc vérifie aussi que l'API Zenarmor refuse un compte sans le privilège |
| `abonnement.png` | la même section, **réelle**, sur un pare-feu client avec un abonnement Zenarmor : tout est activé, rien n'est grisé. Seule la section est photographiée, nom d'hôte masqué ; activer et annuler sont bloqués dans le navigateur. Refaite par `ABONNEMENT=1 OPN_URL=… COMPTE=… MOTDEPASSE=… python3 tools/captures.py`, avec un compte temporaire portant les deux privilèges Kashef, supprimé ensuite |

Refaire (compte de l'interface limité au privilège « Reporting: Kashef audit », mot de passe par l'environnement) :

```sh
OPN_URL=https://<pare-feu>:<port> COMPTE=<compte> MOTDEPASSE=… python3 tools/captures.py
```
