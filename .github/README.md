<!-- Generated from README.en.md by tools/github_readme.py: edit README.en.md, then run the tool. -->
# Kashef for OPNsense

[Français](https://github.com/FathiBenNasr/OPNsense-kashef/blob/main/README.md) · **English**

> OPNsense plugin that has the firewall configuration audited by a [Kashef](https://kashef.convergent.tn) server
> without handing over its secrets: it prepares a sanitised copy, shows it to you with its SHA-256, sends it only
> after you confirm, and brings the audit report back to the firewall. For OPNsense administrators who want an
> independent review of their rules and hardening.

![Review of the sanitised copy before sending](https://github.com/FathiBenNasr/OPNsense-kashef/blob/main/docs/captures/relecture.png)
A sample report is online: https://kashef.convergent.tn/sample

| | |
|---|---|
| Version | 0.8.0 |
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
| OPNsense | 24.7 or newer | full run tried on 2 December 2026 on a test firewall (plugin 0.2.2) |
| Python | 3, OPNsense's | standard library only |
| Kashef API key | — | requested from the plugin page (confirmation link by e-mail, then approval), or https://kashef.convergent.tn/api-key |

## Installation

The plugin is not yet published in the OPNsense repositories: it is installed with the trial script, as root on
the firewall, without building a package.

```sh
# on the machine holding the repository
git archive --format=tar.gz -o os-kashef.tgz HEAD
scp os-kashef.tgz root@<firewall>:/root/
# on the firewall (SSH or console option 8)
mkdir -p /root/os-kashef && tar xzf /root/os-kashef.tgz -C /root/os-kashef
sh /root/os-kashef/tools/install-dev.sh          # remove: … install-dev.sh remove
```

The script copies the files, clears the menu and ACL caches and restarts `configd`; then reload the web GUI.
Installed this way, the plugin does not show in **System › Firmware › Plugins**: its version is shown on its page.
Once installed, close root SSH access if it was opened only for this.

**As a package** (tried on 3 December 2026 on OPNsense 26.7, FreeBSD 15.1): in an `opnsense/plugins` tree,
`make package` in `security/kashef`, then `pkg add work/pkg/os-kashef-0.8.0.pkg` on the firewall. Installed this way,
the plugin shows in **System › Firmware › Plugins** and is removed with `pkg delete os-kashef`.

Details and removal: [docs/ADMINISTRATION.en.md](https://github.com/FathiBenNasr/OPNsense-kashef/blob/main/docs/ADMINISTRATION.en.md#installation).

## Configuration

| Option | Default | Effect |
|---|---|---|
| Kashef server | `https://kashef.convergent.tn` | HTTPS address of the server that analyses the copy |
| API key | — | the server's `rs_…` key; never sent in the copy |
| Report language | English | English, French, German, Spanish, Italian or Arabic |
| Pseudonymise names | yes | hosts, domain, users, e-mail, contacts, MAC addresses |
| Pseudonymise descriptions | no | rule and object descriptions (report harder to read) |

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

Taken by the `tools/captures.py` bench on a real OPNsense 26.7, with fictitious data only (details in
[docs/captures/README.md](https://github.com/FathiBenNasr/OPNsense-kashef/blob/main/docs/captures/README.md)).

| Free key request | Review of the copy | Reports list |
|---|---|---|
| ![Key request](https://github.com/FathiBenNasr/OPNsense-kashef/blob/main/docs/captures/cle.png) | ![Review](https://github.com/FathiBenNasr/OPNsense-kashef/blob/main/docs/captures/relecture.png) | ![Reports](https://github.com/FathiBenNasr/OPNsense-kashef/blob/main/docs/captures/rapports.png) |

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
KASHEF_SRC=/path/to/kashef python3 -m unittest discover -s tests   # with the end-to-end test
```

The tests cover sanitising (secrets removed, findings kept, consistent pseudonyms, DTDs refused), sending refused
for another fingerprint, plain HTTP refused, and a full run against a real Kashef server started locally over
HTTPS. They do not cover the PHP page on a real OPNsense.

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

BSD-2-Clause, the licence of the `opnsense/plugins` repository — full text in [LICENSE](https://github.com/FathiBenNasr/OPNsense-kashef/blob/main/LICENSE).

## Author

Convergent Cloud Computing — contact@convergent.tn
