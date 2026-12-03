# Brouillon — issue à ouvrir sur github.com/opnsense/plugins (avant toute PR)

Règles d'`opnsense/plugins` (CONTRIBUTING.md, branche stable/26.7) pour un nouveau greffon : ouvrir d'abord une
issue et laisser le temps à la discussion ; licence BSD-2 ; pas de binaire précompilé ; base de code initiale
réduite ; **déclarer l'usage d'outils d'IA (nom et modèle)**. Texte ci-dessous, en anglais, à relire par le
propriétaire avant publication. Précédents vérifiés le 3 décembre 2026 dans le README de stable/26.7.

---

**Title:** New plugin proposal: security/kashef — configuration audit report (secrets removed on the firewall first)

**What it does**

`os-kashef` adds *Reporting › Kashef audit*. It prepares a copy of `config.xml` with every secret removed on the
firewall itself (password hashes, pre-shared and private keys, API keys, OTP seeds, RADIUS/LDAP/SNMP/dynamic DNS
secrets) and, optionally, host/user names, e-mail and MAC addresses pseudonymised. The administrator reads the exact
copy (SHA-256 shown) and must confirm before anything is sent. A Kashef server analyses it and the PDF audit report
(rule base, exposure, hardening, VPN crypto, CVEs of the installed version) is fetched back to the firewall; it can
be deleted from the server and the firewall in one click.

Optionally the copy also lists the automatic rules from `/tmp/rules.debug` (label, action, interface, direction,
description only — no address, port or table), so a log collector can match `filterlog` lines of generated rules.

**Size and structure** — about 1,350 lines: MVC model/form/menu/ACL (XML), API and index controllers (PHP),
one Volt page, one configd action file and one backend script (Python 3, standard library only). No service
binary, no dependency outside OPNsense, nothing precompiled. BSD-2-Clause.

**Checks** — `make lint`, `make style` and `make package` are clean on OPNsense 26.7 (FreeBSD 15.1); installed,
used end to end, removed and reinstalled on a real 26.7 firewall.

**What it talks to** — the plugin is a client of a Kashef server: by default the public one
(`https://kashef.convergent.tn`; a **free API key** is requested from the plugin page, confirmed by e-mail; reports are
deleted after 7 days or on request), or a self-hosted Kashef server. The plugin is BSD-2-Clause; **the Kashef server
is proprietary** (Convergent Cloud Computing). We believe this fits the precedents already in the collection that
connect OPNsense to a proprietary service — `security/etpro-telemetry` (Proofpoint), `vendor/sunnyvalley`
(Zenarmor), `security/q-feeds-connector` — with the difference that any OPNsense user gets the audit free of charge.
Privacy by design: nothing leaves the firewall before the administrator has read and confirmed the exact copy;
secrets never leave the firewall; HTTPS with certificate verification only; no telemetry, no automatic update.

**Maintainer** — Convergent Cloud Computing, contact@convergent.tn. Source: https://github.com/FathiBenNasr/OPNsense-kashef
(canonical repository on our own Forgejo, mirrored to GitHub).

**AI disclosure** — written with the help of Claude Code (Anthropic), model Claude Opus 5.5 (`claude-opus-5-5`);
reviewed, tested on real hardware and maintained by the maintainer above.

Would you consider this plugin for `security/`? If yes, we will open a PR against master.
