# Architecture — Kashef for OPNsense

[Français](ARCHITECTURE.md) · **English**

## Goals and constraints

Have an OPNsense configuration audited by a Kashef server without ever handing over a secret, and without a single
byte leaving without the administrator's explicit decision. Constraints: the format and licence of the
`opnsense/plugins` repository (PHP MVC, `configd`, BSD 2-Clause), OPNsense's own Python with no dependency, a public
or self-hosted server.

## Context

```mermaid
flowchart LR
    admin([OPNsense administrator]) -->|web GUI, Kashef audit privilege| fw[OPNsense + plugin]
    fw -->|HTTPS, rs_… key, sanitised copy| k[(Kashef server)]
    k -->|status, score, PDF report| fw
    ka([Kashef administrator]) -->|approves community keys| k
```

## Components

```mermaid
flowchart TB
    subgraph opn[OPNsense firewall]
        view[index.volt — page] --> api[Api/ServiceController.php]
        set[Api/SettingsController.php + Kashef.xml model] --> conf[(config.xml: OPNsense/kashef)]
        api -->|configdpRun| act[actions_kashef.conf]
        act --> py[kashef.py]
        py --> conf2[(/conf/config.xml)]
        py --> rd[(/tmp/rules.debug)]
        py --> state[(/var/db/kashef)]
    end
    py -->|POST /api/v1/analyses · GET status and file · DELETE| server[(Kashef)]
```

| Component | File | Role |
|---|---|---|
| Page | `src/opnsense/mvc/app/views/OPNsense/Kashef/index.volt` | settings, key request, review of the copy, sending, progress, download |
| Settings | `models/OPNsense/Kashef/Kashef.xml`, `controllers/.../Api/SettingsController.php` | server, key, language, pseudonymisation |
| Service | `controllers/.../Api/ServiceController.php` | `prepare`, `send`, `status`, `report`, `delete`, key request; POST and digest checks |
| Engine | `src/opnsense/scripts/OPNsense/Kashef/kashef.py` | sanitising, pseudonyms, automatic rules, HTTPS, local state |
| Texts | `models/OPNsense/Kashef/Texts.php` | page texts in English, French, German, Spanish and Italian |
| ACL and menu | `ACL/ACL.xml`, `Menu/Menu.xml` | "Reporting: Kashef audit" privilege, Reporting entry |

## Main flow

```mermaid
sequenceDiagram
    participant A as Administrator
    participant P as Page
    participant S as kashef.py
    participant K as Kashef server
    A->>P: Prepare the copy
    P->>S: prepare
    S-->>P: sanitised copy (+ automatic rules), list of removals, SHA-256
    A->>P: reads, ticks, Send
    P->>S: send <SHA-256 seen>
    S->>S: SHA-256 of pending.xml == SHA-256 seen? otherwise refused
    S->>K: POST /api/v1/analyses (copy)
    S->>S: deletes pending.xml
    loop every 5 s
        P->>S: status
        S->>K: GET /api/v1/analyses/{id}
    end
    S->>K: GET PDF file
    A->>P: Download the report (attachment, CSP sandbox)
    A->>P: Delete the report
    S->>K: DELETE /api/v1/analyses/{id}
```

## Choices

- **Sanitising on the firewall**, never on the server: a secret that does not leave cannot leak. Rule by element
  name (password, key, secret, community…), keeping flags (`<passwordauth>1</passwordauth>`) and default communities
  (`public` is a finding, not a secret). Public certificates stay (Kashef reads their dates), private keys go.
- **Reviewed digest = sent digest**: sending takes the SHA-256 displayed and refuses any other copy.
- **Automatic rules** (default deny, anti-lockout, bogons…) are not in `config.xml` but carry most `filterlog` lines:
  their label, action, interfaces, direction, log flag and description are read from `/tmp/rules.debug` and joined
  to the copy, so a log collector can match them. No address, port or table is read.
- **IP addresses are not pseudonymised** in this version: changing them would distort the exposure analysis
  (public / private, subnets). A structure-preserving pseudonymisation is being studied.
- Decisions: [adr/](adr/) (in French).
