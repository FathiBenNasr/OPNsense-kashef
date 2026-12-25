# Administration — Kashef for OPNsense

[Français](ADMINISTRATION.md) · **English**

## Installation

The plugin comes from our own signed package repository. The package is built for **OPNsense 26.7, amd64**. As root on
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

OPNsense does not support repositories added by hand: if a firewall update fails, first disable ours (`enabled: no` in
`convergent.conf`).

**Building the package yourself**: the plugin follows the `opnsense/plugins` repository layout (`security/kashef`).

```sh
# on a FreeBSD / OPNsense build machine with the opnsense/plugins tree
cp -R security/kashef /usr/plugins/security/
cd /usr/plugins/security/kashef
make package
# on the firewall
pkg add os-kashef-0.9.0.pkg
```

Copy the tree with `git -c tar.umask=0022 archive`: a plain `git archive` writes the files as 775, and the package
would install them writable by the `wheel` group.

After installation the page **Reporting > Kashef audit** appears. Give the "Reporting: Kashef audit" privilege only
to administrators allowed to decide to send the configuration.

**Trial without a package** (test firewall): copy the repository to the firewall, then as root
`sh tools/install-dev.sh`; remove with `sh tools/install-dev.sh remove`.

**Removal**: remove os-kashef in **System › Firmware › Plugins**, then `/usr/local/etc/pkg/repos/convergent.conf` and
`/usr/local/etc/pkg/fingerprints/Convergent`, then delete `/var/db/kashef` (local copy, state and report). The settings stay
in `config.xml` under `OPNsense/kashef` until removed in the GUI.

## Configuration

| Option (`OPNsense/kashef`) | Default | Effect |
|---|---|---|
| `server` | `https://kashef.convergent.tn` | Kashef server; `https://` required, no path |
| `apikey` | — | `rs_…` key; requested from the plugin page, or at https://kashef.convergent.tn/api-key |
| `language` | `en` | report language: `en`, `fr`, `de`, `es`, `it`, `ar` |
| `keep_summary` | `0` | keep score and findings 90 days after the report is deleted, for the changes in the next report |
| `identity` | `1` | pseudonymises hosts, domain, users, e-mail, contacts, MAC addresses |
| `descriptions` | `0` | also pseudonymises rule and object descriptions |
| `zenarmor` | `0` | joins the Zenarmor policies, where it is installed |

Local files, all `0600` in `/var/db/kashef` (`0700`):

| File | Content | Lifetime |
|---|---|---|
| `pending.xml` | the sanitised copy awaiting review | deleted when sent |
| `state.json` | analyses sent (id, date, status, score), 20 at most | line by line, on "Delete the report" |
| `report-<id>.pdf` | the report of each analysis (PDF) | on "Delete the report" on its line |

`configd` actions: `kashef prepare`, `kashef send <sha256>`, `kashef status`, `kashef delete <id>`.

## Operation

Every action starts from a click, unless "Analyse every change" is ticked: an analysis then starts after each save of
the configuration, with a check every 15 minutes. The last analysis's state is in
`/var/db/kashef/state.json`; the OPNsense system log keeps the `configd` messages ("Kashef: …"). One analysis is
followed at a time: preparing a new one replaces the pending copy.

### Raqib enrolment (0.13.0)

The **Raqib enrolment** section of the page sends the firewall's logs to Raqib without copying any file:
1. **Request the enrolment** makes a key on the firewall and sends a certificate request with the Kashef key of the
   settings (field **Raqib server**, `https://raqib.convergent.tn` by default).
2. The page shows the certificate name and the **key fingerprint**: give it to Raqib's administrator, who approves the
   request in Raqib after comparing it.
3. The page checks every minute. Once the certificate is signed, it installs Raqib's CA, the certificate and the TLS
   syslog destination (`raqib-collect.convergent.tn:6514`, RFC 5424, level info and above, every application). It
   then reloads the trust store and syslog.

A firewall that already sends its logs to Raqib (enabled TLS destination, certificate issued by Raqib) is recognised:
the section shows "Already enrolled" with the certificate name and its end date, and offers no new request.

**Start again** forgets the request and the key made for it; what is already installed stays. Rule logging is set in
the "Settings recommended by Kashef" section.

## Upgrade

**System › Firmware**, with the OPNsense updates. Settings are kept; a pending copy
(`pending.xml`) must be prepared again.

## Public server limits

Free key, approved by hand; 10 analyses per 24 hours; 5 MB per copy; reports deleted after 7 days or at once with
"Delete the report". Privacy notice: https://kashef.convergent.tn/privacy

## Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| "no valid API key in the settings" | key missing or mistyped | paste the `rs_…` key again, save |
| "the Kashef server must be an https:// address" | `http://` address | use `https://` |
| "server answered 401" | key revoked or unknown | request a new key |
| "server answered 429" | daily quota reached | try again the next day |
| "server answered 413" | copy too large (over 5 MB) | remove bulky data (Zenarmor, logs) |
| "Zenarmor settings could not be read" | Zenarmor's database busy or of an unknown form | try again, or untick "Also audit Zenarmor" |
| "the prepared copy changed since it was reviewed" | prepared again, or the configuration changed | prepare, review, send again |
| certificate error | the firewall does not trust the server certificate | check the firewall clock and the server's certificate chain |

## Publishing a version in the package repository

1. Build the package from the version's tag (checks below), then on the build machine:
   `mkdir -p r/All && cp os-kashef-*.pkg r/All/ && pkg repo r`. Copy `r` to the publishing server.
2. Sign; the key leaves Vault through a pipe, never a file. The output folder must not exist:

   ```sh
   vault kv get -field=private_key <key-path> | python3 tools/pkgrepo.py sign r "dist/opnsense/FreeBSD:15:amd64"
   ```

3. Put online: `sh tools/publish-repo.sh <web folder>` (verifies first, then copies the packages before the catalogues).

**Compromised key**: create a new key, publish the new fingerprint, and ask every administrator to move the old one from
`trusted` to `revoked`: `pkg` then refuses any catalogue signed with it.

## Checks before publishing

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
