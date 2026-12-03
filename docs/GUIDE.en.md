# Guide — Kashef for OPNsense

[Français](GUIDE.md) · **English**

## Get a key

On https://kashef.convergent.tn/api-key, fill in the form. Keep the personal link shown: once the request is
approved it shows the key, once.

## Set the plugin up

**Reporting > Kashef audit**: paste the key, choose the report language, leave "Pseudonymise names" ticked, **Save**.

## Have the configuration audited

1. **Prepare the copy**. The page shows the SHA-256, the list of what was removed or replaced, and the full copy.
2. Read the copy. If something must not leave, do not send.
3. Tick "I have reviewed this copy", then **Send to Kashef**.
4. The report appears in the **Reports** list: date sent, id, colour-coded status (`queued` grey, `running` blue,
   `done` green, `failed` red), then score and grade; usually within a minute.
5. **Download the report** on its line, open it in the browser.

Each sending gives a new report, without erasing the earlier ones (20 at most). While the previous report is still
on the Kashef server, the new one starts with the **changes since the previous analysis**: score up or down, findings
fixed, findings that appeared.

## Delete

**Delete the report**, on the line of the chosen report (its id is shown before confirming), erases that analysis on
the Kashef server and its PDF on the firewall; the other reports stay.
