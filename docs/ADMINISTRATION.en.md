# Administration — Kashef for OPNsense

[Français](ADMINISTRATION.md) · **English**

## Installation

The plugin follows the `opnsense/plugins` repository layout (`security/kashef`). Until it is published there:

```sh
# on a FreeBSD / OPNsense build machine with the opnsense/plugins tree
cp -R security/kashef /usr/plugins/security/
cd /usr/plugins/security/kashef
make package
# on the firewall
pkg add os-kashef-0.6.0.pkg
```

Copy the tree with `git -c tar.umask=0022 archive`: a plain `git archive` writes the files as 775, and the package
would install them writable by the `wheel` group.

After installation the page **Reporting > Kashef audit** appears. Give the "Reporting: Kashef audit" privilege only
to administrators allowed to decide to send the configuration.

**Trial without a package** (test firewall): copy the repository to the firewall, then as root
`sh tools/install-dev.sh`; remove with `sh tools/install-dev.sh remove`.

**Removal**: `pkg delete os-kashef`, then delete `/var/db/kashef` (local copy, state and report). The settings stay
in `config.xml` under `OPNsense/kashef` until removed in the GUI.

## Configuration

| Option (`OPNsense/kashef`) | Default | Effect |
|---|---|---|
| `server` | `https://kashef.convergent.tn` | Kashef server; `https://` required, no path |
| `apikey` | — | `rs_…` key; requested from the plugin page, or at https://kashef.convergent.tn/api-key |
| `language` | `en` | report language: `en`, `fr`, `ar` |
| `keep_summary` | `0` | keep score and findings 90 days after the report is deleted, for the changes in the next report |
| `identity` | `1` | pseudonymises hosts, domain, users, e-mail, contacts, MAC addresses |
| `descriptions` | `0` | also pseudonymises rule and object descriptions |

Local files, all `0600` in `/var/db/kashef` (`0700`):

| File | Content | Lifetime |
|---|---|---|
| `pending.xml` | the sanitised copy awaiting review | deleted when sent |
| `state.json` | analyses sent (id, date, status, score), 20 at most | line by line, on "Delete the report" |
| `report-<id>.pdf` | the report of each analysis (PDF) | on "Delete the report" on its line |

`configd` actions: `kashef prepare`, `kashef send <sha256>`, `kashef status`, `kashef delete <id>`.

## Operation

Nothing runs in the background: every action starts from a click. The last analysis's state is in
`/var/db/kashef/state.json`; the OPNsense system log keeps the `configd` messages ("Kashef: …"). One analysis is
followed at a time: preparing a new one replaces the pending copy.

## Upgrade

`pkg upgrade os-kashef` (or **System > Firmware > Plugins** once published). Settings are kept; a pending copy
(`pending.xml`) must be prepared again.

## Public server limits

Free key, approved by hand; 10 analyses per 24 hours; 5 MB per copy; reports deleted after 7 days or at once with
"Delete the report". Privacy notice: https://kashef.convergent.tn/privacy

## Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| "no valid API key in the settings" | key missing or mistyped | paste the `rs_…` key again, save |
| "the Kashef server must be an https:// address" | `http://` address | use `https://` |
| "server answered 401" | key revoked or from another server | request a new key |
| "server answered 429" | daily quota reached | try again the next day |
| "server answered 413" | copy too large (over 5 MB) | remove bulky data (Zenarmor, logs) |
| "the prepared copy changed since it was reviewed" | prepared again, or the configuration changed | prepare, review, send again |
| certificate error | the firewall does not trust the server certificate | check the firewall clock and the server's certificate chain |

## Checks before submitting to OPNsense

Tried on 3 December 2026 on OPNsense 26.7 (FreeBSD 15.1), plugin 0.4.5: all clean.

```sh
# on an OPNsense build machine: plugins and core trees side by side
fetch -o plugins.tgz https://codeload.github.com/opnsense/plugins/tar.gz/refs/heads/stable/26.7
fetch -o core.tgz https://codeload.github.com/opnsense/core/tar.gz/refs/heads/stable/26.7
tar xzf plugins.tgz && mv plugins-stable-26.7 plugins && tar xzf core.tgz && mv core-stable-26.7 core
pkg install py313-pycodestyle php85-phar php85-tokenizer php85-xmlwriter   # phpcs: official PHP_CodeSniffer phar
# from the plugin repository:  git -c tar.umask=0022 archive HEAD security/kashef | ssh … "cd plugins && tar xf -"
cd plugins/security/kashef && make lint && make style && make package
```

Then checked: `pkg add`, prepare (automatic rules joined), send, status `done`, PDF report fetched, delete; then
`pkg delete os-kashef` and reinstall.
