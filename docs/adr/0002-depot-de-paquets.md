# 0002 — Distribuer le greffon par notre propre dépôt de paquets

- État : acceptée
- Date : 2026-12-07

## Contexte

Le greffon ne sera probablement pas repris dans le dépôt officiel d'OPNsense ; l'éditeur conseille de le distribuer
nous-mêmes. Un administrateur doit pouvoir l'installer et le mettre à jour sans construire de paquet.

## Options envisagées

- **Paquet seul à télécharger** (`pkg add`) : aucune mise à jour proposée, aucune signature vérifiée par `pkg`.
- **Dépôt signé par une clé posée sur la machine de construction** : simple, mais cette machine est un pare-feu.
- **Dépôt signé ailleurs** (retenu) : la machine de construction écrit le paquet et un catalogue non signé ;
  `tools/pkgrepo.py` ajoute la signature sur notre serveur.

## Décision

Dépôt statique `https://cdn.convergent.tn/opnsense/${ABI}`, signé en RSA 4096, mode `fingerprints` de `pkg`. La clé
privée vit dans Vault, arrive à l'outil par l'entrée standard et n'est jamais écrite dans un fichier. La priorité du
dépôt (5) est inférieure à celle d'OPNsense (11).

## Conséquences

- L'empreinte publiée (`pkgrepo/convergent.fingerprint`) est la racine de confiance : la changer oblige chaque
  administrateur à installer la nouvelle.
- `pkg` ne connaît que RSA, ECDSA et EdDSA : **pas de signature post-quantique possible** aujourd'hui. Dépendance
  externe, à revoir quand `pkg` proposera ML-DSA.
- Un paquet est construit par version de FreeBSD ; seul `FreeBSD:15:amd64` (OPNsense 26.7) existe pour l'instant.
