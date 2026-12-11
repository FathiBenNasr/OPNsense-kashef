# Security — Kashef for OPNsense

[Français](SECURITE.md) · **English**

## Who can do what

| Actor | Can | Cannot |
|---|---|---|
| User with "Reporting: Kashef audit" | prepare, review, send, download, delete, request a key | send a copy other than the one reviewed |
| Other GUI user | nothing on this page | — |
| Kashef server | receive the sanitised copy, return status and report | reach the firewall (no open port, no callback) |

## Entry points

| Entry point | Authentication | Check |
|---|---|---|
| `/ui/kashef/` | OPNsense session + privilege | ACL `page-reporting-kashef` |
| `/api/kashef/service/prepare`, `send`, `delete` | session or OPNsense API key + privilege | POST required; `send` requires `reviewed=1` and a 64-hex-digit SHA-256 |
| `/api/kashef/service/status`, `report` | same | `report`: attachment, `Content-Security-Policy: sandbox`, `nosniff` |
| `/api/kashef/service/watchstate`, `keep`, `revert` | OPNsense session or API key + privilege | `keep` and `revert`: POST and `confirm=1`; `revert` refused without a pending alert, and restores only the local copy `/var/db/kashef/baseline.xml` (0600), never anything from the server |
| `/api/kashef/visibility/get`, `apply`, `undo` | OPNsense session or API key + separate privilege "Reporting: Kashef recommended settings" | `apply` and `undo`: POST and `confirm=1`, refused to read-only users; `personal=1` as well for DNS; fixed list of settings (`Visibility::ITEMS`), no received value is ever written; refused unless the firewall is a Raqib client |
| `/api/kashef/zenarmor/get`, `apply`, `undo` | OPNsense session or API key + same privilege "Reporting: Kashef recommended settings" | `apply` and `undo`: POST and `confirm=1`, refused to read-only users; fixed list (`ZenarmorFix::ITEMS`: `cti`, `quic`, `security`, `doh`, `advanced`, `stream`); `advanced` and `stream` only if Zenarmor's licence check (`LicenseUtils::checkLimits`) accepts them, `stream` only for a Raqib client and with `personal=1`; syslog-ng relay of fixed content, listening on the loopback only, no received value is ever written; changes made through Zenarmor's own classes, never by writing its database; policies managed from Zenconsole left alone; undo only touches what is still as `apply` left it |
| `configd kashef *` | local root | parameters validated (SHA-256, e-mail address) |

## Personal data and secrets

- **Secrets removed before anything is written**: password hashes, OTP seeds, API keys (`apikeys` subtree), private
  keys (`prv`, `privkey`), pre-shared keys, RADIUS / LDAP / SNMP / dynamic DNS secrets, OpenVPN keys, and the
  plugin's own key. `public` / `private` communities are kept: they are findings.
- **Personal data**: user names, e-mail addresses, contacts, MAC addresses and host names are pseudonymised by
  default; an e-mail address is replaced in any field, descriptions included. IP addresses and descriptions stay
  (descriptions can be pseudonymised).
- **Zenarmor** (option, off by default): its `settings.db` holds a mail password, API keys and users. It is read without being
  changed and never sent: a new database receives a fixed list of tables and columns (`ZEN_TABLES`), without deleted policies
  or unused lists. If it cannot be read, the preparation fails. A site blocked by full address leaves without what follows `?`.
- **Automatic rules** (`/tmp/rules.debug`): only the pf label, action, interfaces, direction, log flag and description
  are joined — never an address, a port or a table. Their descriptions follow the description pseudonymisation
  setting; 2,000 rules at most.
- **Transport**: HTTPS with certificate verification (Python's default context), `https://` enforced; nothing else
  leaves (no telemetry, no automatic update).
- **XML**: DTDs and entities refused (entity expansion attacks).
- **Public server side**: the copy is analysed and not kept, the report is erased after 7 days or on request, the key
  is isolated in its own tenant. https://kashef.convergent.tn/privacy

## Review of 11 December 2026 (0.11.0 → 0.11.1)

Adversarial review of the settings the plugin applies (Zenarmor and logging), read-only, then checked on stargate.
Fixed: the Zenarmor undo data was read before the configuration lock; two administrators applying at the same time
could lose part of it, and undo would have left a setting in place. It is now read, merged and written under the lock,
with no revision when nothing changes. Checked sound: privileges (reading audits gives no right to change settings),
POST and CSRF token, fixed item list, separate personal-data confirmation enforced server-side, licence judged by
Zenarmor and failing closed, ids cast to integers before Zenarmor's query, undo data treated as data (only local
policies still blocked are reopened), syslog-ng relay of fixed content, loopback only, written atomically in 0644, page
texts inserted as text. Remaining: a local process can write lines tagged "zenarmor" into the relay (127.0.0.1:5140); it
can already write to `/var/run/log` under any name, so this is no new capability.

## Residual risks

- **Analyse every change** (option, off by default): the sanitised copy leaves without review at each change. It is
  the only case where a copy leaves the firewall without confirmation; it must have been ticked. A compromised Kashef
  server cannot have anything written on the firewall: at worst it announces a false drop and pushes the
  administrator back to their own kept configuration. The e-mail goes only to the key's address (verified on the
  server side), never to an address given by the plugin.
- An unknown element name carrying a secret (third-party plugin) would go through: the copy is shown for that reason.
- The IP addressing plan leaves as is.
- The report contains the analysed topology: treat it as a confidential document.
- **Package repository**: adding it means trusting our signing key, since a package installs as root. Its priority is
  below OPNsense's and its private key is neither on a firewall nor in the web server's files
  ([decision 0002, in French](adr/0002-depot-de-paquets.md)).
