# Guide — Kashef for OPNsense

[Français](GUIDE.md) · **English**

## Get a key

![Plugin page without a key: settings and request form](captures/cle.png)

On https://kashef.convergent.tn/api-key, fill in the form. Keep the personal link shown: once the request is
approved it shows the key, once.

## Set the plugin up

**Reporting > Kashef audit**: paste the key, choose the report language, leave "Pseudonymise names" ticked, **Save**.

## Have the configuration audited

![Sanitised copy to review, with its fingerprint and what was removed](captures/relecture.png)

1. **Prepare the copy**. The page shows the SHA-256, the list of what was removed or replaced, and the full copy.
2. Read the copy. If something must not leave, do not send.
3. Tick "I have reviewed this copy", then **Send to Kashef**.
4. The report appears in the **Reports** list: date sent, id, colour-coded status (`queued` grey, `running` blue,
   `done` green, `failed` red), then score and grade; usually within a minute.
5. **Download the report** on its line, open it in the browser.

Each sending gives a new report, without erasing the earlier ones (20 at most). While the previous report is still
on the Kashef server, the new one starts with the **changes since the previous analysis**: score up or down, findings
fixed, findings that appeared. The public server erases reports after 7 days: to compare beyond that, tick **Keep
score and findings 90 days** (off by default). Only the score and the findings list then stay, 90 days after the
analysis; neither the report nor the configuration.

## Audit Zenarmor too

Zenarmor's policies are not in the OPNsense configuration. Where it is installed, the page offers **Also audit Zenarmor**
(off by default; also in the settings). Then:

1. **Prepare the copy** shows a second box, **Joined Zenarmor settings**: everything that leaves from Zenarmor, one line per
   setting, what belongs to your site first, its lists of applications and categories last.
2. The report has a Zenarmor chapter: policies, dangerous categories let through, exceptions, interfaces.

User names, groups and MAC addresses of the policies are pseudonymised like the rest; the names of policies and lists are too
with **Pseudonymise descriptions**. Sites and networks stay: they are what is audited.

## Analyse every change

Tick **Analyse every change** (and, if wanted, **E-mail each report**), then **Save**. From then on:

1. After each save of the configuration, the plugin waits until the saves stop (90 seconds), prepares the same
   sanitised copy as by hand and sends it without asking again. A save that changes nothing sends nothing. A check
   every 15 minutes catches a change made outside the GUI.
2. The score is compared with the **kept configuration**'s (the last one whose score did not go down, or the one you
   kept).
3. If the Kashef server changed version since, or if the score went down on another day, the kept configuration is
   first analysed again, without e-mail, so that both scores come from the same server. This analysis counts towards the
   daily limit and its report is deleted at once.
4. If the score went down, the system status (top of every page) shows a "Kashef" alert. The **Analyse every change**
   section of the plugin page shows the scores before and after, what changed (secrets hidden), and two buttons:
   - **Keep the change**: the current configuration becomes the reference;
   - **Go back to the kept configuration**: the **whole** kept configuration is restored (a new revision, visible in
     System > Configuration > History), then every service is reloaded. Every change made since is undone, the
     listed ones and any other.
4. Firewall rules and aliases are not active before the click on **Apply**: the alert usually comes first, which
   leaves time to go back without having applied.

With **Also audit Zenarmor**, a change made in Zenarmor alone does not start an analysis; it counts at the next change of the
configuration. **Go back to the kept configuration** does not touch Zenarmor's policies.

With a community key, the public server accepts 10 analyses per 24 hours: beyond, the round fails and the page says
so; the next one retries. To make room, the plugin deletes its own oldest automatic analyses (never those sent by
hand).

## Prepare the logs for Raqib

![What the firewall sends to Raqib or not, one line ticked](captures/journalisation.png)

![With a Zenarmor subscription (real firewall): nothing greyed, everything on](captures/abonnement.png)

For Raqib clients only, once log sending is set up. In **Settings recommended by Kashef**, the **Logging for Raqib** group lists what the firewall already sends and what
it does not.

1. Tick the lines you want. Nothing is ticked beforehand.
2. Click **Turn on the ticked lines** and confirm. DNS queries ask for a second confirmation: they show the sites each
   person visits, who must be informed.
3. The service concerned is reloaded. Restarting Suricata in IPS mode or the DNS resolver can interrupt traffic for a few
   seconds: choose a quiet moment.

**Undo the changes made here** puts the settings back, without touching those you changed yourself since. The privilege
"Reporting: Kashef recommended settings" is needed.

## Recommended Zenarmor settings (same section)

When Zenarmor is installed, the **Zenarmor** group of the same section shows these settings, and whether they
are on. Those the Zenarmor licence does not allow (Free, or expired) are greyed, with the reason; Zenarmor itself
decides.

- **Cloud Threat Intelligence**: Zenarmor asks its cloud about each new site; malware and phishing are recognised the day
  they appear.
- **Block QUIC (HTTP/3)**: TLS inspection cannot decrypt QUIC; once it is blocked, browsers use HTTPS over TCP and sites
  keep working. Policies managed from Zenconsole are left alone: the page counts them, change them in Zenconsole.
- **Block malware and phishing sites** (Malware/Virus, Phishing) and **Block DNS over HTTPS**, which bypasses DNS
  filtering and DNS logs: without a subscription.
- **Block botnets, outbreaks and spyware** (advanced categories): with a Zenarmor subscription.
- **Send Zenarmor sessions to Raqib**: with a Zenarmor subscription, on a firewall that already sends its logs to Raqib.
  Zenarmor sends its sessions to `127.0.0.1:5140` (UDP); the plugin writes
  `/usr/local/etc/syslog-ng.conf.d/kashef-zenarmor.conf` (unless a relay already listens on that port) to put them back
  into the local log, from where they leave for Raqib. Personal data: asked separately.

Tick (logging lines too if needed: one button), click **Turn on the ticked lines** and confirm: the change goes through Zenarmor, as on its own pages, and Zenarmor
reloads its policies (a few seconds). **Undo the changes made here** reverts what was turned on here, except what you
changed yourself since. Same privilege as the logging.

## Rule changes proposed by Kashef

Section **Rule changes proposed by Kashef**, with its own privilege ("Firewall: Kashef rule changes"): reading audits
or turning on logging does not give the right to change rules.

1. **Fetch the proposed changes**: the plugin asks Kashef for the plan of this firewall's last analysis. Only
   reductions on filter rules (Firewall > Rules, those with an identifier): *disable* a rule that never matches,
   *delete* a redundant or already disabled rule.
2. Each line is **checked again on this firewall**: the rule must still exist, with the same action and interface.
   Otherwise the line says so ("changed since the analysis", "no longer exists", "done already") and cannot be ticked.
   An **active block rule** is never removed from here, even if the analysis finds it useless: that judgement cannot
   be redone on the firewall, it belongs to a human.
3. Tick, click **Apply the ticked changes** and confirm: a copy of the configuration is written to
   `/conf/kashef/avant-<date>.xml` (root only, the last ten kept), the rules are changed, the configuration saved and
   the filter reloaded.
4. **120 seconds to confirm**: check that the expected traffic still flows, then **Keep the changes**. Without an
   answer — page closed, access lost —, a timer started on the firewall restores the copy and reloads the filter.
   **Roll back now** does it at once.
5. Once confirmed, **Put back the rules changed here** restores them as they were (a copy is taken first), except
   those you changed yourself since.

The restore brings back the **whole** configuration of the moment of the copy: another change made during the
120 seconds is lost too. The copies in `System > Configuration > Backups` remain a second way back. A community key
requested from the plugin gets the plan; one requested elsewhere does not (403).

## Delete

![Reports with status, score and checkboxes, two lines selected](captures/rapports.png)

For several reports: tick their lines, or the box in the header for all, then the bin at the bottom of the table.

**Delete the report**, on the line of the chosen report (its id is shown before confirming), erases that analysis on
the Kashef server and its PDF on the firewall; the other reports stay. With the option off, the score and findings
kept for that report are erased too.
