<!-- Generated from README.en.md by tools/github_readme.py: edit README.en.md, then run the tool. -->
# Kashef for OPNsense

[Français](https://github.com/FathiBenNasr/OPNsense-kashef/blob/main/README.md) · **English**

> OPNsense plugin that has the firewall configuration audited by our [Kashef](https://kashef.convergent.tn) server
> without handing over its secrets: it prepares a sanitised copy, shows it to you with its SHA-256, sends it only
> after you confirm, and brings the audit report back to the firewall. For OPNsense administrators who want an
> independent review of their rules and hardening.

![Review of the sanitised copy before sending](https://github.com/FathiBenNasr/OPNsense-kashef/blob/main/docs/captures/relecture.png)
A sample report is online: https://kashef.convergent.tn/sample

| | |
|---|---|
| Version | 0.12.1 |
| Profile | plugin |
| Parent software | OPNsense |
| Licence | BSD-2-Clause |
| Reference repository | `git.convergent.tn/fbennasr/OPNsense-kashef` |

## Features

- A copy of the configuration **without any secret**: password hashes, pre-shared and private keys, API keys, OTP
  seeds, RADIUS, LDAP, SNMP and dynamic DNS secrets, and the plugin's own API key.
- **Automatic rules joined** (`kashef_auto_rules` section, visible in the reviewed copy): default deny, anti-lockout,
  bogons… read from `/tmp/rules.debug`, with only their pf label, action, interfaces, direction and description, so a
  log collector (Raqib) can match their `filterlog` lines.
- Optional **pseudonymisation**: host, domain and user names, e-mail, MAC addresses (and descriptions). Kashef's
  findings stay the same, checked on the test configuration.
- **Settings recommended by Kashef**, turned on line by line and undoable: logging to Raqib (Suricata, CrowdSec,
  default deny, silent rules, DNS queries), and for Zenarmor threat intelligence, blocking QUIC, malware and phishing
  sites, DNS over HTTPS, advanced categories, and sending sessions to Raqib. What the Zenarmor licence does not allow
  is greyed, with the reason.
- **Rule changes proposed by Kashef** (own privilege): disable a rule that never matches, delete a redundant or
  already disabled rule — nothing else. Each rule is checked again on the firewall, a copy of the configuration is
  taken, and unless confirmed within 120 seconds it comes back by itself, even if the page lost the firewall. Changed
  rules can be put back with one click.
- **Zenarmor audited too** (option, offered where it is installed): its policies are joined to the copy and shown before
  sending; never its passwords, API keys, users or traffic reports.
- **Nothing leaves without you**: the exact copy is shown with its SHA-256; sending needs your confirmation and only
  accepts the copy with that fingerprint.
- The audit report **comes back to the firewall** (English, French, German, Spanish, Italian or Arabic), as a download; score, grade, alerts.
- **Analysis of every change** (option, off by default): after each save of the configuration (and every
  15 minutes as a fallback), the sanitised copy is sent without asking again and its score compared with the kept
  configuration's. If it went down, an alert shows in the system status of every page, with what changed (secrets
  hidden) and two buttons: **Keep the change** or **Go back to the kept configuration** (the whole configuration,
  then every service reloaded). For rules and aliases, the alert usually comes before the click on **Apply**. The
  report can also be e-mailed to the address of the API key.
- **Immediate deletion** of the report on the Kashef server and on the firewall, in one click.
- Works with the Kashef public server (free key, requested from the plugin page and approved by hand).

## Requirements

| Component | Version | Note |
|---|---|---|
| OPNsense | 26.7 (community edition), amd64 | the version the package is built for and tried on |
| OPNsense Business Edition | 26.10, amd64 | built on 26.7 (26.10.1: 26.7.10), same FreeBSD 15 base: same package; not yet tried on a real firewall |
| Python | 3, OPNsense's | standard library only |
| Kashef API key | — | requested from the plugin page (confirmation link by e-mail, then approval), or https://kashef.convergent.tn/api-key |

## Installation

The plugin comes from our own signed package repository. The package is built for **OPNsense 26.7, amd64**, and also fits the **Business Edition 26.10**, which is built on 26.7. As root on
the firewall (SSH or console option 8):

```sh
mkdir -p /usr/local/etc/pkg/fingerprints/Convergent/trusted /usr/local/etc/pkg/fingerprints/Convergent/revoked
fetch -o /usr/local/etc/pkg/fingerprints/Convergent/trusted/convergent https://pkg.convergent.tn/opnsense/convergent.fingerprint
cat /usr/local/etc/pkg/fingerprints/Convergent/trusted/convergent
fetch -o /usr/local/etc/pkg/repos/convergent.conf https://pkg.convergent.tn/opnsense/convergent.conf
pkg update -r Convergent
```

Before `pkg update`, compare the fingerprint shown by `cat` with this one; if it differs, stop and write to us:

```text
86a202eacd56b1bd6031b9d25eceefd29164bfee0df5d3f7eb524512fbc5af9b
```

Update OPNsense first (**System › Firmware › Status**, "Check for updates"): when its core is behind, it can refuse to
install any plugin, with "Installation out of date".

Then, in the GUI: **System › Firmware › Plugins**, click "Click to view the community plugins" and install **os-kashef**
(or, on the command line, `configctl firmware install os-kashef`). Do not install it with `pkg install`: OPNsense would
not record it in its configuration and would list it as "misconfigured". Already done? In the same place: **Resolve
plugin conflicts › Reset all local conflicts**.

The plugin is removed in the same place. Close root SSH
access if it was opened only for the installation.

Details and removal: [docs/ADMINISTRATION.en.md](https://github.com/FathiBenNasr/OPNsense-kashef/blob/main/docs/ADMINISTRATION.en.md#installation).

## Configuration

| Option | Default | Effect |
|---|---|---|
| Kashef server | `https://kashef.convergent.tn` | HTTPS address of the server that analyses the copy |
| API key | — | the server's `rs_…` key; never sent in the copy |
| Report language | English | English, French, German, Spanish, Italian or Arabic |
| Pseudonymise names | yes | hosts, domain, users, e-mail, contacts, MAC addresses |
| Pseudonymise descriptions | no | rule and object descriptions (report harder to read) |
| Also audit Zenarmor | no | joins its policies to the copy; shown only where Zenarmor is installed |

Full reference: [docs/ADMINISTRATION.en.md](https://github.com/FathiBenNasr/OPNsense-kashef/blob/main/docs/ADMINISTRATION.en.md#configuration).

## Usage

1. **Reporting > Kashef audit**: **Request a key** (confirmation link by e-mail, then approval by the operator; the
   plugin fetches and stores the key itself), or paste an `rs_…` key received from Kashef; save.
2. **Prepare the copy**: read the sanitised copy and the list of what was removed.
3. Tick "I have reviewed this copy", then **Send to Kashef**.
4. The report joins the **Reports** list (colour-coded status); **Download the report** on its line.
5. **Delete the report** on the chosen line when you no longer need it (the public server deletes it after 7 days
   otherwise). The other reports stay; kept, the previous one feeds the changes shown in the next one.

Step-by-step guide: [docs/GUIDE.en.md](https://github.com/FathiBenNasr/OPNsense-kashef/blob/main/docs/GUIDE.en.md).

## Screenshots

Taken by the `tools/captures.py` bench on a real OPNsense 26.7, with fictitious data only, except the last
one (details in [docs/captures/README.md](https://github.com/FathiBenNasr/OPNsense-kashef/blob/main/docs/captures/README.md)).

| Free key request | Review of the copy | Reports list |
|---|---|---|
| ![Key request](https://github.com/FathiBenNasr/OPNsense-kashef/blob/main/docs/captures/cle.png) | ![Review](https://github.com/FathiBenNasr/OPNsense-kashef/blob/main/docs/captures/relecture.png) | ![Reports](https://github.com/FathiBenNasr/OPNsense-kashef/blob/main/docs/captures/rapports.png) |

| Recommended settings, free licence | The same with a Zenarmor subscription (real firewall) |
|---|---|
| ![Recommended settings, two lines greyed for lack of a licence](https://github.com/FathiBenNasr/OPNsense-kashef/blob/main/docs/captures/journalisation.png) | ![Recommended settings with a subscription: everything on](https://github.com/FathiBenNasr/OPNsense-kashef/blob/main/docs/captures/abonnement.png) |

## Architecture

The page (PHP, OPNsense MVC) calls through `configd` a Python script that sanitises, sends, follows and deletes.
The Kashef server receives the copy through its REST API (`/api/v1/analyses`).

```mermaid
flowchart LR
    admin([Administrator]) -->|web GUI| ui[Kashef audit page]
    ui -->|configd| script[kashef.py]
    script -->|reads| conf[(/conf/config.xml)]
    script -->|sanitised copy, HTTPS + key| kashef[(Kashef server)]
    kashef -->|PDF report| script
```

Details: [docs/ARCHITECTURE.en.md](https://github.com/FathiBenNasr/OPNsense-kashef/blob/main/docs/ARCHITECTURE.en.md).

## Security

Only users with the "Reporting: Kashef audit" privilege see the page. The script sends only the copy whose SHA-256
the administrator saw, over HTTPS with certificate verification; the report is served as an attachment under a
`sandbox` policy: it never runs in the firewall GUI's origin. Details: [docs/SECURITE.en.md](https://github.com/FathiBenNasr/OPNsense-kashef/blob/main/docs/SECURITE.en.md).
Report a vulnerability: [SECURITY.md](https://github.com/FathiBenNasr/OPNsense-kashef/blob/main/SECURITY.md).

## Tests

```sh
python3 -m unittest discover -s tests
phpunit --no-configuration tests/VisibilityTest.php
phpunit --no-configuration tests/ZenarmorFixTest.php
```

The tests cover sanitising (secrets removed, findings kept, consistent pseudonyms, DTDs refused), sending refused
for another fingerprint and plain HTTP refused. The tests that talk to Kashef run on our side only and are skipped
elsewhere. No test covers the PHP page on a real OPNsense.

## Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| "no valid API key" | key missing or mistyped | paste the `rs_…` key again, save |
| "server answered 429" | daily quota reached (10 analyses) | try again tomorrow |
| "the prepared copy changed" | the configuration changed since it was prepared | prepare and review again |

More: [docs/ADMINISTRATION.en.md](https://github.com/FathiBenNasr/OPNsense-kashef/blob/main/docs/ADMINISTRATION.en.md#troubleshooting).

## Documentation

| Document | For |
|---|---|
| [User guide](https://github.com/FathiBenNasr/OPNsense-kashef/blob/main/docs/GUIDE.en.md) · [Français](https://github.com/FathiBenNasr/OPNsense-kashef/blob/main/docs/GUIDE.md) | users |
| [Administration](https://github.com/FathiBenNasr/OPNsense-kashef/blob/main/docs/ADMINISTRATION.en.md) · [Français](https://github.com/FathiBenNasr/OPNsense-kashef/blob/main/docs/ADMINISTRATION.md) | administrators |
| [Architecture](https://github.com/FathiBenNasr/OPNsense-kashef/blob/main/docs/ARCHITECTURE.en.md) | developers |
| [Security](https://github.com/FathiBenNasr/OPNsense-kashef/blob/main/docs/SECURITE.en.md) | security officer, DPO |
| [Architecture decisions](https://github.com/FathiBenNasr/OPNsense-kashef/blob/main/docs/adr/) | developers |

## History

Changes of each version: [CHANGELOG.md](https://github.com/FathiBenNasr/OPNsense-kashef/blob/main/CHANGELOG.md).

## Licence

BSD-2-Clause, the licence of the OPNsense plugins — full text in [LICENSE](https://github.com/FathiBenNasr/OPNsense-kashef/blob/main/LICENSE).

## Author

Convergent Cloud Computing — contact@convergent.tn
