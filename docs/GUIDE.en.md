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
4. The status goes from `queued` to `done`, usually within a minute; score and grade appear.
5. **Download the report**, open it in the browser.

## Delete

**Delete the report** erases the analysis on the Kashef server and the local files.
