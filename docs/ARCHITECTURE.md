# Architecture — Kashef pour OPNsense

**Français** · [English](ARCHITECTURE.en.md)

## Objectifs et contraintes

Faire auditer une configuration OPNsense par un serveur Kashef sans jamais livrer de secret, et sans qu'un octet
parte sans la décision explicite de l'administrateur. Contraintes : format et licence du dépôt `opnsense/plugins`
(MVC PHP, `configd`, BSD 2 clauses), Python standard d'OPNsense sans dépendance, serveur public ou auto-hébergé.

## Contexte

```mermaid
flowchart LR
    admin([Administrateur OPNsense]) -->|interface web, privilège Kashef audit| fw[OPNsense + greffon]
    fw -->|HTTPS, clé rs_…, copie nettoyée| k[(Serveur Kashef)]
    k -->|état, note, rapport PDF| fw
    ka([Administrateur Kashef]) -->|approuve les clés communautaires| k
```

## Composants

```mermaid
flowchart TB
    subgraph opn[Pare-feu OPNsense]
        view[index.volt — page] --> api[Api/ServiceController.php]
        set[Api/SettingsController.php + modèle Kashef.xml] --> conf[(config.xml : OPNsense/kashef)]
        api -->|configdpRun| act[actions_kashef.conf]
        act --> py[kashef.py]
        py --> conf2[(/conf/config.xml)]
        py --> rd[(/tmp/rules.debug)]
        py --> state[(/var/db/kashef)]
    end
    py -->|POST /api/v1/analyses · GET état et fichier · DELETE| server[(Kashef)]
```

| Composant | Fichier | Rôle |
|---|---|---|
| Page | `src/opnsense/mvc/app/views/OPNsense/Kashef/index.volt` | réglages, relecture de la copie, envoi, suivi, téléchargement |
| Réglages | `models/OPNsense/Kashef/Kashef.xml`, `controllers/.../Api/SettingsController.php` | serveur, clé, langue, pseudonymisation |
| Service | `controllers/.../Api/ServiceController.php` | `prepare`, `send`, `status`, `report`, `delete` ; contrôle POST et empreinte |
| Moteur | `src/opnsense/scripts/OPNsense/Kashef/kashef.py` | nettoyage, pseudonymes, HTTPS, état local |
| Droits et menu | `ACL/ACL.xml`, `Menu/Menu.xml` | privilège « Reporting: Kashef audit », entrée Rapports |

## Parcours principal

```mermaid
sequenceDiagram
    participant A as Administrateur
    participant P as Page
    participant S as kashef.py
    participant K as Serveur Kashef
    A->>P: Préparer la copie
    P->>S: prepare
    S-->>P: copie nettoyée, liste des retraits, SHA-256
    A->>P: relit, coche, Envoyer
    P->>S: send <SHA-256 vu>
    S->>S: SHA-256 de pending.xml == SHA-256 vu ? sinon refus
    S->>K: POST /api/v1/analyses (copie)
    S->>S: supprime pending.xml
    loop toutes les 5 s
        P->>S: status
        S->>K: GET /api/v1/analyses/{id}
    end
    S->>K: GET fichier PDF
    A->>P: Télécharger le rapport (pièce jointe, CSP sandbox)
    A->>P: Supprimer le rapport
    S->>K: DELETE /api/v1/analyses/{id}
```

## Choix

- **Nettoyage sur le pare-feu**, jamais sur le serveur : un secret qui ne part pas ne peut pas fuir. Règle par nom
  d'élément (mot de passe, clé, secret, communauté…), en gardant les drapeaux (`<passwordauth>1</passwordauth>`) et
  les communautés par défaut (`public` est un constat, pas un secret). Les certificats publics restent (Kashef lit
  leurs dates), les clés privées partent.
- **Empreinte relue = empreinte envoyée** : l'envoi prend le SHA-256 affiché et refuse toute autre copie.
- **Règles automatiques** (refus par défaut, anti-verrouillage, bogons…) : absentes de `config.xml`, elles portent
  pourtant l'essentiel des lignes `filterlog`. Leur libellé, action, interfaces, sens, journalisation et description
  sont lus dans `/tmp/rules.debug` et joints à la copie, pour qu'un collecteur de journaux les rattache. Aucune
  adresse, aucun port, aucune table n'est lu.
- **Pas d'adresses IP pseudonymisées** dans cette version : changer les adresses fausserait l'analyse d'exposition
  (public / privé, sous-réseaux). Une pseudonymisation qui conserve cette structure est à l'étude.
- Décisions : [adr/](adr/).
