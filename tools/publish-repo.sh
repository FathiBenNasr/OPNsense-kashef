#!/bin/sh
# Puts the signed repository (dist/opnsense) online. Run on the web server, as root, after tools/pkgrepo.py sign.
# Nothing is copied unless every catalogue verifies; packages go first and catalogues last, so that a firewall
# never reads a catalogue naming a package that is not there yet. Old packages stay.
set -eu
HERE=$(cd "$(dirname "$0")/.." && pwd)
SRC="$HERE/dist/opnsense"
DST="${1:?usage: publish-repo.sh <web folder of the repository>}"
umask 022

for abi in "$SRC"/FreeBSD:*; do python3 "$HERE/tools/pkgrepo.py" verify "$abi"; done
for abi in "$SRC"/FreeBSD:*; do
    out="$DST/$(basename "$abi")"
    mkdir -p "$out/All"
    install -m 0644 "$abi"/All/*.pkg "$out/All/"
    for f in packagesite.pkg data.pkg meta meta.conf; do
        install -m 0644 "$abi/$f" "$out/.$f.new"
        mv -f "$out/.$f.new" "$out/$f"
    done
done
install -m 0644 "$HERE/pkgrepo/convergent.conf" "$HERE/pkgrepo/convergent.fingerprint" "$DST/"
if command -v restorecon >/dev/null; then restorecon -R "$DST"; fi
echo "Online: $DST"
