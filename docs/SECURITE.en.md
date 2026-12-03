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
| `configd kashef *` | local root | parameters validated (SHA-256, e-mail address) |

## Personal data and secrets

- **Secrets removed before anything is written**: password hashes, OTP seeds, API keys (`apikeys` subtree), private
  keys (`prv`, `privkey`), pre-shared keys, RADIUS / LDAP / SNMP / dynamic DNS secrets, OpenVPN keys, and the
  plugin's own key. `public` / `private` communities are kept: they are findings.
- **Personal data**: user names, e-mail addresses, contacts, MAC addresses and host names are pseudonymised by
  default. IP addresses and descriptions stay (descriptions can be pseudonymised).
- **Automatic rules** (`/tmp/rules.debug`): only the pf label, action, interfaces, direction, log flag and description
  are joined — never an address, a port or a table. Their descriptions follow the description pseudonymisation
  setting; 2,000 rules at most.
- **Transport**: HTTPS with certificate verification (Python's default context), `https://` enforced; nothing else
  leaves (no telemetry, no automatic update).
- **XML**: DTDs and entities refused (entity expansion attacks).
- **Public server side**: the copy is analysed and not kept, the report is erased after 7 days or on request, the key
  is isolated in its own tenant. https://kashef.convergent.tn/privacy

## Residual risks

- An unknown element name carrying a secret (third-party plugin) would go through: the copy is shown for that reason.
- The IP addressing plan leaves as is.
- The report contains the analysed topology: treat it as a confidential document.
