#!/bin/sh
# Trial install of the Kashef plugin on an OPNsense firewall, without building a package.
# Run as root on the firewall, from the unpacked repository:  sh tools/install-dev.sh
# Remove with:  sh tools/install-dev.sh remove
set -eu
HERE=$(cd "$(dirname "$0")/.." && pwd)
SRC="$HERE/security/kashef/src/opnsense"
DST=/usr/local/opnsense
FILES=$(cd "$SRC" && find . -type f)

if [ "${1:-}" = "remove" ]; then
    for f in $FILES; do rm -f "$DST/$f"; done
    rmdir "$DST/mvc/app/models/OPNsense/Kashef/Menu" "$DST/mvc/app/models/OPNsense/Kashef/ACL" \
          "$DST/mvc/app/models/OPNsense/Kashef" "$DST/mvc/app/controllers/OPNsense/Kashef/Api" \
          "$DST/mvc/app/controllers/OPNsense/Kashef/forms" "$DST/mvc/app/controllers/OPNsense/Kashef" \
          "$DST/mvc/app/views/OPNsense/Kashef" "$DST/scripts/OPNsense/Kashef" 2>/dev/null || true
    rm -rf /var/db/kashef
    echo "Kashef plugin files removed (settings stay in config.xml under OPNsense/kashef)."
else
    [ -f /usr/local/opnsense/version/core ] || { echo "not an OPNsense system"; exit 1; }
    for f in $FILES; do
        mkdir -p "$DST/$(dirname "$f")"
        install -m 0644 "$SRC/$f" "$DST/$f"
    done
    chmod 0755 "$DST/scripts/OPNsense/Kashef/kashef.py"
    echo "Installed os-kashef $(sed -n 's/^PLUGIN_VERSION=[[:space:]]*//p' "$HERE/security/kashef/Makefile"): $(echo "$FILES" | wc -l | tr -d ' ') files."
fi
# menu and ACL caches: /var/lib/php/tmp on current releases, /tmp on older ones
rm -f /var/lib/php/tmp/opnsense_menu_cache.xml /var/lib/php/tmp/opnsense_acl_cache.json \
      /tmp/opnsense_menu_cache.xml /tmp/opnsense_acl_cache.json
service configd restart
echo "Done. Reload the web GUI: Reporting > Kashef audit (or open https://<firewall>/ui/kashef/)."
