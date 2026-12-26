#!/usr/local/bin/python3
"""Kashef plugin backend (called by configd): prepare a sanitised copy of the configuration, send it to a Kashef
server once the administrator has reviewed it, follow the analysis, fetch the report, delete it from the server.

    kashef.py prepare            sanitised copy of /conf/config.xml -> /var/db/kashef/pending.xml, JSON summary
    kashef.py send <sha256>      sends pending.xml, only if its SHA-256 is the one the administrator reviewed
    kashef.py status             lists the analyses sent; fetches each PDF report when it is ready
    kashef.py delete <id>[,<id>] deletes analyses on the server and their reports on the firewall
    kashef.py info               administrator e-mail and host name (to prefill the key request), request state
    kashef.py keyrequest E N O   asks the Kashef server for a community key (base64url e-mail, name, organisation)
    kashef.py keystatus          follows the key request; once approved, the key is kept in apikey.pending (0600)
    kashef.py keydone            forgets the request and the pending key (the GUI saved it in the settings)
    kashef.py watch [--settle]   watch-on-change (option, off by default): a changed configuration is sent, analysed,
                                 its score compared with the previous one; a lower score raises an alert
    kashef.py watchstate         the alert, if any, with the list of what changed since the kept configuration
    kashef.py keep               the administrator keeps the change: the current configuration becomes the reference
    kashef.py enrol              Raqib enrolment: key made here, certificate request sent with the Kashef key
    kashef.py enrolstatus        follows the request; once signed by Raqib, installs the certificate and the syslog
                                 destination (raqib_install.php)
    kashef.py enrolforget        forgets the request and the key made for it (to start again)

Nothing leaves the firewall except on `send`, and `send` only sends the exact bytes shown by `prepare` (same
SHA-256) — or, when the administrator turned watch-on-change on, on `watch`, which sends the same sanitised copy
of each new configuration without asking again. Secrets are removed before anything is written: password hashes, pre-shared keys, private keys, API
keys, OTP seeds, RADIUS / LDAP / SNMP / dynamic DNS secrets. Kashef does not need them. Only the Python standard
library is used.

Option `zenarmor` (off by default, offered when Zenarmor is installed): its policies are joined to the copy. They live
in its own database, next to passwords, API keys and users: that file is never sent. A new database is built with the
tables and columns of ZEN_TABLES only, and everything it holds is shown before sending.
"""
import fcntl
import hashlib
import hmac
import io
import json
import os
import re
import secrets
import sqlite3
import ssl
import subprocess
import sys
import tarfile
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
import xml.etree.ElementTree as ET

VERSION = "0.15.1"                               # = PLUGIN_VERSION of the Makefile (tests/test_version.py)
CONFIG = "/conf/config.xml"
STATE_DIR = "/var/db/kashef"
PENDING = os.path.join(STATE_DIR, "pending.xml")
STATE = os.path.join(STATE_DIR, "state.json")
KEYREQ = os.path.join(STATE_DIR, "keyreq.json")
KEYPENDING = os.path.join(STATE_DIR, "apikey.pending")
HOSTID = "/etc/hostid"                          # kern.hostuuid of this firewall (FreeBSD)
DEVICE_ID_RE = re.compile(r"^opnsense-[0-9a-f]{16}$")
RULES_DEBUG = "/tmp/rules.debug"                # the ruleset OPNsense loaded into pf, automatic rules included
AUTO_RULE_RE = re.compile(r'^(pass|block|match)\b(.*?)\blabel "([0-9a-f]{32})"[^#]*(?:#\s*(.*))?$')
MAX_AUTO_RULES = 2000
EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,24}$")
MAX_BYTES = 5 * 1024 * 1024
PLACEHOLDER = "*removed-by-kashef-plugin*"

# element names whose text is a secret (compared lower-case); flags such as <passwordauth>1</passwordauth> are kept
SECRET_RE = re.compile(r"^(password|passwd|pass|passphrase|.*-?password|bcrypt-hash|sha512-hash|md5-hash|nt-hash|"
                       r"otp_seed|prv|privkey|privatekey|private_key|psk|pre-shared-key|presharedkey|shared_key|"
                       r"static_key|key|secret|.*_secret|.*secret|ldap_bindpw|bindpw|apikey|api_key|token|"
                       r"authorizedkeys|tls|tlsauth|tls_key|key-string|auth_key|authkey|md5sigpass|"
                       r"rocommunity|rwcommunity|community)$")
FLAG_RE = re.compile(r"^(|0|1|yes|no|on|off|true|false|enabled|disabled|\d{1,6})$", re.I)
SUBTREES = {"apikeys"}                          # removed whole: API key / secret pairs of users
DEFAULT_COMMUNITIES = {"public", "private"}     # kept as is: Kashef flags a default community name
IDENTITY_TAGS = {"hostname", "domain", "email", "contact", "location", "fullname", "comment",
                 "localdomain", "customerid", "cloudmanagementuuid"}      # the last three: Zenarmor's section
# an address in any other field (mail sender and recipients, Zenarmor account, description…)
EMAIL_ANY_RE = re.compile(r"[A-Za-z0-9._%+-]{1,64}@(?:[A-Za-z0-9-]{1,63}\.){1,8}[A-Za-z]{2,24}\b")


def _local(tag):
    return tag.rsplit("}", 1)[-1].lower() if isinstance(tag, str) else ""


class Pseudonyms:
    """Consistent replacements: the same name always becomes the same pseudonym within one copy."""

    def __init__(self):
        self.key = secrets.token_bytes(16)
        self.maps = {}

    def of(self, kind, value):
        m = self.maps.setdefault(kind, {})
        if value not in m:
            m[value] = f"{kind}{len(m) + 1}"
        return m[value]

    def mac(self, value):
        d = hmac.new(self.key, value.lower().encode(), "sha256").digest()
        return "02:" + ":".join(f"{b:02x}" for b in d[:5])          # locally administered, stable per value


def auto_rules(text):
    """The rules OPNsense generates itself (default deny, anti-lockout, bogons, firewall's own traffic…), read from
    the pf ruleset: they are not in config.xml, yet filterlog names them by their label. Only the label, action,
    interfaces, direction, log flag and the description comment are kept — no address, port or table."""
    out = {}
    for line in (text or "").splitlines():
        m = AUTO_RULE_RE.match(line.strip())
        if not m:
            continue
        action, middle, label, descr = m.group(1), m.group(2), m.group(3), (m.group(4) or "").strip()[:200]
        itf = re.search(r"\bon\s+(?:!\s*)?(\{[^}]*\}|[A-Za-z0-9_.]+)", middle)
        itfs = [i for i in re.split(r"[\s,{}]+", itf.group(1)) if i] if itf else []
        direction = re.search(r"\b(in|out)\b", middle)
        r = out.setdefault(label, {"label": label, "action": action, "descr": descr, "interfaces": [],
                                   "direction": direction.group(1) if direction else "any", "log": False})
        r["interfaces"] += [i for i in itfs if i not in r["interfaces"]]
        r["log"] = r["log"] or bool(re.search(r"\blog\b", middle))
        if len(out) >= MAX_AUTO_RULES:
            break
    return list(out.values())


def sanitise(data, identity=True, descriptions=False, automatic=None, pseud=None):
    """-> (sanitised XML bytes, summary dict). Raises ValueError for something that is not an OPNsense config."""
    if len(data) > MAX_BYTES * 4:
        raise ValueError("configuration too large")
    if re.search(rb"<!DOCTYPE|<!ENTITY", data[:4096]):
        raise ValueError("DTD or entity declarations are not accepted")
    root = ET.fromstring(data)
    if _local(root.tag) not in ("opnsense", "pfsense"):
        raise ValueError("not an OPNsense configuration")
    removed, pseud = {}, pseud or Pseudonyms()

    def count(k):
        removed[k] = removed.get(k, 0) + 1

    def walk(parent, path):
        for el in list(parent):
            tag = _local(el.tag)
            here = path + [tag]
            if tag in SUBTREES:
                parent.remove(el)
                count(tag)
                continue
            text = (el.text or "").strip()
            if len(el) == 0 and SECRET_RE.match(tag) and not FLAG_RE.match(text):
                if tag in ("rocommunity", "rwcommunity", "community") and text.lower() in DEFAULT_COMMUNITIES:
                    pass                                         # a default community name is a finding, not a secret
                else:
                    el.text = PLACEHOLDER
                    count(tag)
            elif len(el) == 0 and text and identity:
                if tag in IDENTITY_TAGS:
                    el.text = {"hostname": pseud.of("host", text), "domain": "example.lan",
                               "localdomain": "example.lan"}.get(tag, PLACEHOLDER)
                    count("identity:" + tag)
                elif tag == "name" and path[-1:] == ["user"]:
                    el.text = pseud.of("user", text)
                    count("identity:user")
                elif tag == "mac" and re.match(r"^[0-9A-Fa-f:.-]{12,17}$", text):
                    el.text = pseud.mac(text)
                    count("identity:mac")
                elif "@" in text and EMAIL_ANY_RE.search(text):
                    el.text = EMAIL_ANY_RE.sub(lambda m: pseud.of("mail", m.group(0).lower()) + "@example.lan", text)
                    count("identity:email")
            if len(el) == 0 and text and descriptions and tag in ("descr", "description"):
                el.text = pseud.of("note", text)
                count("descriptions")
            walk(el, here)

    walk(root, [_local(root.tag)])
    if automatic:
        holder = ET.SubElement(root, "kashef_auto_rules", {"source": "rules.debug"})
        for r in automatic:
            el = ET.SubElement(holder, "rule", {"label": r["label"], "action": r["action"], "direction": r["direction"],
                                                "interface": ",".join(r["interfaces"]), "log": "1" if r["log"] else "0"})
            el.text = pseud.of("note", r["descr"]) if descriptions and r["descr"] else r["descr"]
    out = ET.tostring(root, encoding="utf-8", xml_declaration=True)
    if len(out) > MAX_BYTES:
        raise ValueError(f"sanitised configuration over {MAX_BYTES // (1024 * 1024)} MB")
    return out, {"removed": dict(sorted(removed.items())), "sha256": hashlib.sha256(out).hexdigest(),
                 "size": len(out), "identity": identity, "descriptions": descriptions,
                 "automatic_rules": len(automatic or [])}


# ------------------------------------------------------------------ Zenarmor
ZEN_DBS = ("/usr/local/zenarmor/userdefined/config/settings.db", "/usr/local/sensei/userdefined/config/settings.db")
MAX_ZEN_ROWS = 500000
# the only tables and columns that can leave the firewall; what belongs to this site first, Zenarmor's catalogues last
ZEN_TABLES = {
    "sensei_version": ("id", "version"),
    "policies": ("id", "name", "usernames", "groups", "interfaces", "vlans", "networks", "macaddresses", "directions",
                 "delete_status", "status", "block_untrusted_devices", "webcategory_type", "sort_number", "is_cloud",
                 "is_centralized", "safe_search", "tls_enabled", "tls_webs_all", "tls_lazy_inspection", "block_ech"),
    "interface_settings": ("mode", "lan_interface", "lan_desc", "wan_interface", "wan_desc", "tags"),
    "global_sites": ("site", "action", "status"),
    "shun_networks": ("network", "status"),
    "scheduled_report": ("enabled", "mail_server_connection_security"),
    "schedules": ("id", "name"),
    "policies_schedules": ("policy_id", "schedule_id"),
    "policy_custom_web_categories": ("policy_id", "custom_web_categories_id"),
    "custom_web_categories": ("id", "name", "action"),
    "custom_web_category_sites": ("custom_web_categories_id", "site"),
    "policy_url_blocks": ("policy_id", "host", "path", "status"),
    "policy_tls_domains": ("policy_id", "domain", "is_disabled"),
    "policy_file_reputation": ("policy_id", "enabled", "action"),
    "policy_web_categories": ("policy_id", "web_categories_id", "action"),
    "policy_app_categories": ("policy_id", "application_id", "action"),
    "tls_pinned_cert_sites": ("action",),
    "web_categories": ("id", "name", "is_security_category", "is_advanced"),
    "application_categories": ("id", "name"),
    "applications": ("id", "name", "application_category_id"),
}
ZEN_SITES = {("global_sites", "site"), ("custom_web_category_sites", "site"), ("policy_url_blocks", "host"),
             ("policy_tls_domains", "domain")}
ZEN_NOTES = {("policies", "name"), ("custom_web_categories", "name"), ("schedules", "name"),
             ("interface_settings", "lan_desc"), ("interface_settings", "wan_desc")}


def zen_db():
    """Path of Zenarmor's settings on this firewall, or None when it is not installed."""
    return next((p for p in ZEN_DBS if os.path.isfile(p)), None)


def zen_read(path):
    """{table: (columns, types, rows)} of ZEN_TABLES, as they are now. Read only, in one transaction (Zenarmor may be
    writing). What belongs to a deleted policy, or to a list no policy uses, is left out."""
    out, total = {}, 0
    try:
        c = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=10, isolation_level=None)
        try:
            c.execute("BEGIN")
            tables = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            for table, wanted in ZEN_TABLES.items():
                if table not in tables:
                    continue
                have = {r[1]: r[2].upper() for r in c.execute(f"PRAGMA table_info({table})")}
                cols = [x for x in wanted if x in have]
                if not cols:
                    continue
                names = ", ".join(f'"{x}"' for x in cols)
                rows = [list(r) for r in c.execute(f"SELECT {names} FROM {table} ORDER BY rowid LIMIT {MAX_ZEN_ROWS + 1}")]
                total += len(rows)
                if total > MAX_ZEN_ROWS:
                    raise ValueError("Zenarmor settings too large")
                # the declared type decides how SQLite compares a policy number with a text
                out[table] = (cols, ["INTEGER" if "INT" in have[x] else "TEXT" for x in cols], rows)
        finally:
            c.close()
    except sqlite3.Error as e:
        raise ValueError(f"Zenarmor settings could not be read ({e}): try again, or untick the Zenarmor option")
    if "policies" not in out or not {"id", "name"} <= set(out["policies"][0]):
        raise ValueError("Zenarmor settings of an unknown form: untick the Zenarmor option")

    def keep(table, col, ids):
        if table in out and col in out[table][0]:
            i = out[table][0].index(col)
            out[table][2][:] = [r for r in out[table][2] if str(r[i]) in ids]

    def ids(table, col):
        return {str(r[out[table][0].index(col)]) for r in out[table][2]} if table in out and col in out[table][0] else set()

    if "delete_status" in out["policies"][0]:
        i = out["policies"][0].index("delete_status")
        out["policies"][2][:] = [r for r in out["policies"][2] if not r[i]]
    for table in ZEN_TABLES:
        keep(table, "policy_id", ids("policies", "id"))
    used = ids("policy_custom_web_categories", "custom_web_categories_id")
    keep("custom_web_categories", "id", used)
    keep("custom_web_category_sites", "custom_web_categories_id", used)
    keep("schedules", "id", ids("policies_schedules", "schedule_id"))
    return out


def zen_sanitise(tables, identity, descriptions, pseud, domain=""):
    """Pseudonymises the rows in place, like the configuration (same names, same pseudonyms). -> {what: count}"""
    removed = {}
    domain = (domain or "").strip().strip(".").lower()
    domain = domain if "." in domain else ""             # "lan" or "tn" alone would also match other sites

    def count(k):
        removed[k] = removed.get(k, 0) + 1

    def each(value, fn):
        return ",".join(fn(x.strip()) for x in re.split(r"[,;]", value) if x.strip())

    def site(value):
        low = value.lower()
        if domain and (low == domain or low.endswith("." + domain)):
            count("zenarmor:domain")
            return value[:len(value) - len(domain)] + "example.lan"
        return value

    for table, (cols, _, rows) in tables.items():
        for row in rows:
            for i, col in enumerate(cols):
                v = row[i]
                if isinstance(v, bytes):
                    v = row[i] = v.decode("utf-8", "replace")
                if not isinstance(v, str) or not v:
                    continue
                if (table, col) == ("policy_url_blocks", "path"):
                    v = re.split(r"[?#]", v)[0]          # a query string can carry a token
                if identity and table == "policies" and col in ("usernames", "groups", "macaddresses"):
                    kind = {"usernames": "user", "groups": "group"}.get(col)
                    v = each(v, (lambda x: pseud.of(kind, x)) if kind else pseud.mac)
                    count("zenarmor:" + col)
                elif identity and (table, col) in ZEN_SITES:
                    v = site(v)
                if descriptions and (table, col) in ZEN_NOTES and not (table == "policies" and str(row[cols.index("id")]) == "0"):
                    v = pseud.of("note", v)
                    count("zenarmor:names")
                row[i] = v
    return removed


def zen_build(tables):
    """A new SQLite database holding these rows and nothing else -> its bytes."""
    path = os.path.join(STATE_DIR, "zenarmor.tmp")
    os.makedirs(STATE_DIR, mode=0o700, exist_ok=True)
    try:
        if os.path.lexists(path):
            os.remove(path)
        os.close(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
        c = sqlite3.connect(path)
        try:
            for table, (cols, types, rows) in tables.items():
                c.execute(f"CREATE TABLE {table} (" + ", ".join(f'"{x}" {t}' for x, t in zip(cols, types)) + ")")
                c.executemany(f"INSERT INTO {table} VALUES ({', '.join('?' * len(cols))})", rows)
            c.commit()
        finally:
            c.close()
        with open(path, "rb") as fh:
            return fh.read()
    finally:
        for p in (path, path + "-journal"):
            if os.path.lexists(p):
                os.remove(p)


def zen_text(tables):
    """Everything the joined database holds, one line per row, for the administrator to read before sending."""
    out = []
    for table, (cols, _, rows) in tables.items():
        out.append(f"== {table} ({len(rows)}): " + " | ".join(cols))
        out += [" | ".join("" if v is None else str(v).replace("\r", " ").replace("\n", " ") for v in r) for r in rows]
        out.append("")
    return "\n".join(out)


def zen_join(config, db):
    """The sanitised configuration and the joined database in one archive, the form of a Zenarmor backup."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for name, data in (("config.xml", config), ("settings.db", db)):
            ti = tarfile.TarInfo(name)
            ti.size, ti.mode = len(data), 0o600
            tar.addfile(ti, io.BytesIO(data))
    return buf.getvalue()


# ------------------------------------------------------------------ settings and state
RAQIB_DIR = os.path.join(STATE_DIR, "raqib")      # 0700: the key made for Raqib, the request, the certificate
OPENSSL = "/usr/bin/openssl"
PHP = "/usr/local/bin/php"
INSTALLER = "/usr/local/opnsense/scripts/OPNsense/Kashef/raqib_install.php"
CN_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}@[a-z0-9][a-z0-9-]{0,62}$")
ENROL_ID_RE = re.compile(r"^[0-9a-f]{20}$")


def settings(path=None):
    r = ET.parse(path or CONFIG).getroot().find("OPNsense/kashef")

    def get(k, d=""):
        el = r.find(k) if r is not None else None
        return ((el.text or d) if el is not None else d).strip()
    return {"server": get("server", "https://kashef.convergent.tn").rstrip("/"), "apikey": get("apikey"),
            "language": get("language", "en"), "identity": get("identity", "1") == "1",
            "descriptions": get("descriptions", "0") == "1", "keep_summary": get("keep_summary", "0") == "1",
            "zenarmor": get("zenarmor", "0") == "1",
            "watch": get("watch", "0") == "1", "notify": get("notify", "1") == "1",
            "raqib": get("raqib", "https://raqib.convergent.tn").rstrip("/")}


def _write(path, data, mode=0o600):
    os.makedirs(STATE_DIR, mode=0o700, exist_ok=True)
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data if isinstance(data, bytes) else data.encode())
    os.replace(tmp, path)


def _state():
    try:
        with open(STATE, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return {}


def _request(cfg, method, path, body=None, headers=None, raw=False):
    if not cfg["server"].startswith("https://"):
        raise ValueError("the Kashef server must be an https:// address")
    if not re.match(r"^rs_[A-Za-z0-9_-]{30,80}$", cfg["apikey"]):
        raise ValueError("no valid API key in the settings")
    req = urllib.request.Request(cfg["server"] + path, data=body, method=method,
                                 headers={"Authorization": "Bearer " + cfg["apikey"], "User-Agent": "os-kashef/" + VERSION,
                                          **(headers or {})})
    with urllib.request.urlopen(req, timeout=60, context=ssl.create_default_context()) as r:
        data = r.read(60 * 1024 * 1024)
    return data if raw else (json.loads(data) if data else {})


def _public(cfg, method, path, body=None, headers=None):
    """A call that needs no API key (the key request itself)."""
    if not cfg["server"].startswith("https://"):
        raise ValueError("the Kashef server must be an https:// address")
    req = urllib.request.Request(cfg["server"] + path, data=body, method=method,
                                 headers={"User-Agent": "os-kashef/" + VERSION, **(headers or {})})
    with urllib.request.urlopen(req, timeout=60, context=ssl.create_default_context()) as r:
        data = r.read(1024 * 1024)
    return json.loads(data) if data else {}


def _b64(s):
    import base64
    s = (s or "").strip()
    try:
        return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4)).decode("utf-8").strip()
    except (ValueError, UnicodeDecodeError):
        raise ValueError("invalid parameter")


# ------------------------------------------------------------------ community key, requested from the firewall
def device_id(hostid=None, state=None):
    """This firewall's identifier at Kashef: "opnsense-" + 16 hex of SHA-256 of its host UUID. Stable across
    reboots and plugin reinstalls, different on every firewall, and it reveals neither the UUID nor the host name.
    Without a host UUID, a random identifier drawn once and kept in the plugin's state."""
    try:
        with open(hostid or HOSTID, encoding="ascii") as fh:
            u = fh.read().strip().lower()
        if re.match(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", u) and u.strip("0-"):
            return "opnsense-" + hashlib.sha256(b"kashef-device:" + u.encode()).hexdigest()[:16]
    except (OSError, UnicodeDecodeError):
        pass
    state = state or os.path.join(STATE_DIR, "device_id")      # fallback when the firewall has no host UUID
    try:
        with open(state, encoding="ascii") as fh:
            v = fh.read().strip()
        if DEVICE_ID_RE.match(v):
            return v
    except (OSError, UnicodeDecodeError):
        pass
    v = "opnsense-" + secrets.token_hex(8)
    _write(state, v)
    return v


def info(path=None):
    """The e-mail address of the first administrator that has one (root first), and the host name."""
    r = ET.parse(path or CONFIG).getroot()
    users = r.findall("system/user")
    users.sort(key=lambda u: (u.findtext("name") != "root", u.findtext("scope") != "system"))
    email = next((u.findtext("email").strip() for u in users if (u.findtext("email") or "").strip()), "")
    out = {"plugin_version": VERSION, "device_id": device_id(), "email": email if EMAIL_RE.match(email) else "", "hostname": (r.findtext("system/hostname") or "").strip(),
           "zenarmor": zen_db() is not None,
           "has_key": bool(re.match(r"^rs_[A-Za-z0-9_-]{30,80}$", settings(path)["apikey"]))}
    try:
        with open(KEYREQ, encoding="utf-8") as fh:
            out["request"] = {"id": json.load(fh)["id"]}
    except (OSError, ValueError, KeyError):
        pass
    return out


def keyrequest(email, name, org, path=None):
    cfg = settings(path)
    email, name, org = _b64(email), _b64(name), _b64(org)
    if not EMAIL_RE.match(email):
        raise ValueError("invalid e-mail address")
    if not name or len(name) > 100 or len(org) > 120:
        raise ValueError("name (1 to 100 characters) and organisation (at most 120) required")
    poll = secrets.token_urlsafe(48)                       # stays on this firewall; the server keeps its hash
    # WHY: with identity pseudonymised (the default) the host name never leaves the firewall, here no more than in
    # the configuration itself: it often carries the client's or the site's name
    host = info(path)["hostname"] if not cfg["identity"] else ""
    body = {"email": email, "name": name, "org": org, "consent": True, "poll_key": poll, "source": "opnsense-plugin",
            "lang": cfg["language"], "purpose": "OPNsense plugin on " + (host or "a firewall")}
    res = _public(cfg, "POST", "/api/v1/key-requests", json.dumps(body).encode(), {"Content-Type": "application/json"})
    _write(KEYREQ, json.dumps({"id": res["id"], "poll_key": poll, "server": cfg["server"]}))
    return {"status": res.get("status", "unverified"), "id": res["id"], "verify_hours": res.get("verify_hours")}


def keystatus(path=None):
    cfg = settings(path)
    if os.path.exists(KEYPENDING):
        with open(KEYPENDING, encoding="utf-8") as fh:
            return {"status": "issued", "key": fh.read().strip()}
    try:
        with open(KEYREQ, encoding="utf-8") as fh:
            rq = json.load(fh)
    except (OSError, ValueError):
        return {"status": "none"}
    if rq.get("server") != cfg["server"]:
        raise ValueError("the Kashef server changed since the request: request a key again")
    if not re.match(r"^kr_[0-9a-f]{16}$", rq.get("id", "")):
        raise ValueError("corrupted request state")
    res = _public(cfg, "GET", f"/api/v1/key-requests/{rq['id']}", headers={"Authorization": "Poll " + rq["poll_key"]})
    st = res.get("status", "unknown")
    if st == "issued" and re.match(r"^rs_[A-Za-z0-9_-]{30,80}$", res.get("key", "")):
        _write(KEYPENDING, res["key"])                     # kept until the GUI has saved it in the settings
        os.remove(KEYREQ)
        return {"status": "issued", "key": res["key"]}
    if st in ("rejected", "expired", "claimed"):
        os.remove(KEYREQ)
    return {"status": st, "id": rq["id"]}


def keydone():
    for p in (KEYREQ, KEYPENDING):
        try:
            os.remove(p)
        except FileNotFoundError:
            pass
    return {"status": "done"}


# ------------------------------------------------------------------ Raqib enrolment (0.13.0)
def _raqib(cfg, method, path, body=None):
    """A call to Raqib with this firewall's Kashef key: Raqib asks Kashef whose key it is."""
    if not cfg["raqib"].startswith("https://"):
        raise ValueError("the Raqib server must be an https:// address")
    if not re.match(r"^rs_[A-Za-z0-9_-]{30,80}$", cfg["apikey"]):
        raise ValueError("no valid API key in the settings")
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(cfg["raqib"] + path, data=data, method=method,
                                 headers={"Authorization": "Bearer " + cfg["apikey"], "User-Agent": "os-kashef/" + VERSION,
                                          "Content-Type": "application/json", "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=60, context=ssl.create_default_context()) as r:
        out = r.read(256 * 1024)
    return json.loads(out) if out else {}


def _openssl(*args, data=None):
    """openssl with an argument list, never a shell; -> standard output."""
    r = subprocess.run([OPENSSL, *args], input=data, capture_output=True, timeout=60, check=False)
    if r.returncode != 0:
        raise ValueError("openssl " + args[0] + " failed")
    return r.stdout


def pubkey_fingerprint(pem):
    """SHA-256 of a public key (SubjectPublicKeyInfo, DER), in the same form Raqib shows next to the request."""
    import base64
    body = "".join(ln for ln in pem.decode("ascii").splitlines() if ln and not ln.startswith("-----"))
    h = hashlib.sha256(base64.b64decode(body)).hexdigest()
    return ":".join(h[i:i + 4] for i in range(0, 64, 4))


def _enrol_state():
    try:
        with open(os.path.join(RAQIB_DIR, "enrol.json"), encoding="utf-8") as fh:
            st = json.load(fh)
        return st if isinstance(st, dict) else {}
    except (OSError, ValueError):
        return {}


def _enrol_save(st):
    os.makedirs(RAQIB_DIR, mode=0o700, exist_ok=True)
    _write(os.path.join(RAQIB_DIR, "enrol.json"), json.dumps(st))


def raqib_enrolled(path=None):
    """An enabled TLS syslog destination whose client certificate Raqib issued (O=Raqib, CN firewall@client), as
    Visibility::target sees it: this firewall already sends its logs to Raqib, enrolled here or by hand (0.13.3).
    -> {"cn", "until"} or None."""
    import base64
    r = ET.parse(path or CONFIG).getroot()
    certs = {c.findtext("refid") or "": c.findtext("crt") or "" for c in r.findall("cert")}
    for d in r.findall("OPNsense/Syslog/destinations/destination"):
        if (d.findtext("enabled") or "") != "1" or (d.findtext("transport") or "") not in ("tls4", "tls6"):
            continue
        crt = certs.get(d.findtext("certificate") or "", "") if d.findtext("certificate") else ""
        if not crt:
            continue
        try:
            pem = base64.b64decode(crt, validate=False)
            out = _openssl("x509", "-noout", "-subject", "-enddate", "-nameopt", "RFC2253", data=pem).decode()
        except (ValueError, RuntimeError, subprocess.SubprocessError):
            continue
        subject = re.search(r"^subject=(.*)$", out, re.M)
        parts = dict(x.split("=", 1) for x in (subject.group(1).split(",") if subject else []) if "=" in x)
        cn = parts.get("CN", "")
        if parts.get("O") == "Raqib" and re.match(r"^[^@\s]+@[^@\s]+$", cn):
            until = re.search(r"^notAfter=(.*)$", out, re.M)
            return {"cn": cn, "until": until.group(1).strip() if until else ""}
    return None


def enrol(path=None):
    """The private key is made here and never leaves the firewall; Raqib receives a certificate request, and an
    administrator at Raqib approves it after comparing the key fingerprint shown here."""
    cfg = settings(path)
    already = raqib_enrolled(path)
    if already and _enrol_state().get("status") != "installed":
        raise ValueError(f"this firewall already sends its logs to Raqib as {already['cn']}")
    ext = device_id()
    host = info(path)["hostname"]
    name = _raqib(cfg, "POST", "/api/v1/enrol/name", {"external_id": ext, "hostname": host})
    cn = str(name.get("cn", ""))
    if not CN_RE.match(cn):
        raise ValueError("Raqib answered an invalid certificate name")
    os.makedirs(RAQIB_DIR, mode=0o700, exist_ok=True)
    os.chmod(RAQIB_DIR, 0o700)
    key = os.path.join(RAQIB_DIR, "raqib.key")
    old = os.umask(0o077)
    try:
        _openssl("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", key + ".new")
        os.chmod(key + ".new", 0o600)
        csr = _openssl("req", "-new", "-key", key + ".new", "-subj", "/CN=" + cn + "/O=Raqib")
    finally:
        os.umask(old)
    fp = pubkey_fingerprint(_openssl("pkey", "-in", key + ".new", "-pubout"))
    res = _raqib(cfg, "POST", "/api/v1/enrol", {"external_id": ext, "hostname": host, "csr": csr.decode("ascii")})
    if not ENROL_ID_RE.match(str(res.get("id", ""))) or res.get("fingerprint") != fp:
        raise ValueError("Raqib did not record this key: start again")
    os.replace(key + ".new", key)
    _enrol_save({"id": res["id"], "cn": cn, "fingerprint": fp, "status": "pending", "server": cfg["raqib"], "ext": ext})
    return {"status": "pending", "cn": cn, "fingerprint": fp}


def enrolstatus(path=None, install=True):
    st = _enrol_state()
    if not st.get("id"):
        already = raqib_enrolled(path)
        return dict(already, status="enrolled") if already else {"status": "none"}
    if st.get("status") == "installed":
        return {"status": "installed", "cn": st["cn"], "fingerprint": st["fingerprint"]}
    cfg = settings(path)
    if st.get("server") != cfg["raqib"] or not ENROL_ID_RE.match(st["id"]):
        raise ValueError("the Raqib server changed since the request: start again")
    res = _raqib(cfg, "GET", f"/api/v1/enrol/{st['id']}?external_id={urllib.parse.quote(st['ext'], safe='')}")
    status = str(res.get("status", "unknown"))
    out = {"status": status, "cn": st["cn"], "fingerprint": st["fingerprint"]}
    if status != "signed":
        return out
    chain = str(res.get("certificate", "")).encode("ascii", "replace")
    key = os.path.join(RAQIB_DIR, "raqib.key")
    # the certificate must carry this firewall's key and the name asked for, whatever the server says
    if pubkey_fingerprint(_openssl("x509", "-pubkey", "-noout", data=chain)) != st["fingerprint"] \
            or pubkey_fingerprint(_openssl("pkey", "-in", key, "-pubout")) != st["fingerprint"]:
        raise ValueError("the certificate does not match the key made here: refused")
    subject = _openssl("x509", "-noout", "-subject", "-nameopt", "RFC2253", data=chain).decode().strip()
    if not re.match(r"^subject=(O=Raqib,)?CN=" + re.escape(st["cn"]) + r"(,O=Raqib)?$", subject):
        raise ValueError("the certificate does not carry the name asked for: refused")
    _write(os.path.join(RAQIB_DIR, "raqib.pem"), chain)
    if not install:
        return out
    r = subprocess.run([PHP, INSTALLER, st["cn"]], capture_output=True, timeout=300, check=False)
    try:
        done = json.loads(r.stdout.decode("utf-8", "replace").strip().splitlines()[-1])
    except (ValueError, IndexError):
        done = {"error": "the installer gave no answer"}
    if r.returncode != 0 or "error" in done:
        return dict(out, status="install_failed", error=str(done.get("error", "installer failed"))[:300])
    st["status"] = "installed"
    _enrol_save(st)
    return dict(out, status="installed", **{k: done[k] for k in ("ca", "cert", "destination") if k in done})


def enrolforget():
    for n in ("enrol.json", "raqib.key", "raqib.key.new", "raqib.pem"):
        try:
            os.remove(os.path.join(RAQIB_DIR, n))
        except FileNotFoundError:
            pass
    return {"status": "none"}


# ------------------------------------------------------------------ actions
def prepare(data=None):
    cfg = settings()
    if data is None:
        with open(CONFIG, "rb") as fh:
            data = fh.read()
    try:
        with open(RULES_DEBUG, encoding="utf-8", errors="replace") as fh:
            automatic = auto_rules(fh.read())
    except OSError:
        automatic = None                                 # no pf ruleset yet: the copy goes without automatic rules
    pseud = Pseudonyms()
    out, summary = sanitise(data, cfg["identity"], cfg["descriptions"], automatic, pseud)
    summary["preview"] = out.decode("utf-8", "replace")
    path = zen_db() if cfg.get("zenarmor") else None
    if path:
        tables = zen_read(path)
        # digest of the settings themselves: pseudonyms change with every copy. It stays on the firewall
        digest = hashlib.sha256(json.dumps(tables, sort_keys=True, default=repr).encode()).hexdigest()
        domain = ET.fromstring(data).findtext("system/domain")
        summary["removed"].update(zen_sanitise(tables, cfg["identity"], cfg["descriptions"], pseud, domain))
        out = zen_join(out, zen_build(tables))
        if len(out) > MAX_BYTES:
            raise ValueError(f"copy with Zenarmor over {MAX_BYTES // (1024 * 1024)} MB: untick the Zenarmor option")
        summary.update(sha256=hashlib.sha256(out).hexdigest(), size=len(out),
                       zenarmor={"policies": len(tables["policies"][2]), "digest": digest, "preview": zen_text(tables)})
    _write(PENDING, out)
    return summary


ID_RE = re.compile(r"^an_[0-9a-f]{24}$")
MAX_KEPT = 20                                   # analyses listed on the page; delete old ones to send more


def report_path(aid):
    """The PDF of one analysis on the firewall (one file per analysis: a new one never replaces an older one)."""
    if not ID_RE.match(aid or ""):
        raise ValueError("invalid analysis id")
    return os.path.join(STATE_DIR, f"report-{aid}.pdf")


def _analyses():
    """Analyses sent from this firewall, newest first. Migrates the single-analysis state of 0.4.x."""
    st = _state()
    if "analyses" in st:
        return [a for a in st["analyses"] if ID_RE.match(a.get("id") or "")]
    if ID_RE.match(st.get("id") or ""):
        old = os.path.join(STATE_DIR, "report.pdf")
        if os.path.exists(old):
            os.replace(old, report_path(st["id"]))
        return [st]
    return []


def _save(analyses):
    _write(STATE, json.dumps({"analyses": analyses}))


def send(reviewed_sha, auto=False, notify=True):
    cfg = settings()
    analyses = _analyses()
    if auto:                                     # watch-on-change makes room by itself: its oldest analysis goes
        while len(analyses) >= MAX_KEPT and any(a.get("auto") for a in analyses):
            delete(next(a for a in reversed(analyses) if a.get("auto"))["id"])
            analyses = _analyses()
    if len(analyses) >= MAX_KEPT:
        raise ValueError(f"{MAX_KEPT} reports are kept already: delete older ones first")
    with open(PENDING, "rb") as fh:
        data = fh.read()
    if not re.match(r"^[0-9a-f]{64}$", reviewed_sha or "") or not hmac.compare_digest(hashlib.sha256(data).hexdigest(), reviewed_sha):
        raise ValueError("the prepared copy changed since it was reviewed: prepare and review it again")
    boundary = uuid.uuid4().hex
    fields = [("device.external_id", device_id()), ("outputs", "pdf"), ("languages", cfg["language"]),
              ("keep_summary", "1" if cfg["keep_summary"] else "0")]
    if auto:
        fields.append(("notify", "1" if cfg["notify"] and notify else "0"))
    parts = b"".join(f"--{boundary}\r\nContent-Disposition: form-data; name=\"{k}\"\r\n\r\n{v}\r\n".encode() for k, v in fields)
    name, kind = ("config.tar.gz", "application/gzip") if data[:2] == b"\x1f\x8b" else ("config.xml", "application/xml")
    parts += (f"--{boundary}\r\nContent-Disposition: form-data; name=\"config\"; filename=\"{name}\"\r\n"
              f"Content-Type: {kind}\r\n\r\n").encode() + data + f"\r\n--{boundary}--\r\n".encode()
    res = _request(cfg, "POST", "/api/v1/analyses", parts, {"Content-Type": f"multipart/form-data; boundary={boundary}"})
    if not ID_RE.match(res.get("id") or ""):
        raise ValueError("the server did not return an analysis id")
    st = {"id": res["id"], "sent": time.time(), "sha256": reviewed_sha, "status": res.get("status", "queued")}
    if auto:
        st["auto"] = True
    _save([st] + analyses)
    os.remove(PENDING)                                   # the copy was sent: nothing sanitised lingers on disk
    return st


def status():
    """Every analysis sent from here, newest first. Those still queued or running are asked to the server, and the
    PDF of a finished one is fetched once (report-<id>.pdf)."""
    cfg, analyses = settings(), _analyses()
    for st in analyses:
        if st.get("status") == "failed" or (st.get("status") == "done" and os.path.exists(report_path(st["id"]))):
            continue
        res = _request(cfg, "GET", f"/api/v1/analyses/{st['id']}")
        st["status"] = res.get("status", "unknown")
        if st["status"] == "done":
            pdf = next((f for f in res.get("files", []) if f.get("kind") == "pdf"), None)   # community keys: PDF only
            if pdf and re.match(r"^/api/v1/analyses/an_[0-9a-f]{24}/files/[A-Za-z0-9._-]+$", pdf.get("url", "")):
                body = _request(cfg, "GET", pdf["url"], raw=True)
                if not body.startswith(b"%PDF-"):
                    raise ValueError("the server did not return a PDF report")
                _write(report_path(st["id"]), body)
            st["score"] = (res.get("score") or {}).get("overall")
            st["grade"] = (res.get("score") or {}).get("grade")
            st["alerts"] = (res.get("score") or {}).get("alerts", [])
            st["notify"] = res.get("notify")
            st["engine"] = res.get("rulescope_version")  # the server's version: scores of two versions do not compare
        elif st["status"] == "failed":
            st["error"] = res.get("error")
    if analyses:
        _save(analyses)
    out = [dict(st, report=os.path.exists(report_path(st["id"]))) for st in analyses]
    return {"analyses": out, "status": out[0]["status"] if out else "none"}


def delete(aid, forget=False):
    """Deletes ONE analysis: on the Kashef server, its PDF on the firewall, and its line on the page."""
    path = report_path(aid)                              # validates the id
    cfg, analyses = settings(), _analyses()
    if aid not in {a["id"] for a in analyses}:
        raise ValueError("unknown analysis")
    try:                                                 # option off: the kept score and findings go too
        _request(cfg, "DELETE", f"/api/v1/analyses/{aid}" + ("" if cfg["keep_summary"] and not forget else "?forget=1"))
    except urllib.error.HTTPError as e:
        if e.code != 404:
            raise
    try:
        os.remove(path)
    except FileNotFoundError:
        pass
    _save([a for a in analyses if a["id"] != aid])
    return {"status": "deleted", "id": aid}


def delete_many(ids):
    """Deletes the analyses named (comma-separated). Every id is checked before the first one goes; a server error on
    one leaves it listed and does not stop the others."""
    ids = list(dict.fromkeys(ids.split(",")))
    known = {a["id"] for a in _analyses()}
    if not 0 < len(ids) <= MAX_KEPT * 2 or any(not report_path(i) or i not in known for i in ids):
        raise ValueError("unknown analysis")
    deleted, failed = [], []
    for i in ids:
        try:
            delete(i)
            deleted.append(i)
        except (OSError, ValueError):                    # HTTPError and URLError are OSErrors
            failed.append(i)
    return {"status": "partial" if failed else "deleted", "deleted": deleted, "failed": failed}


# ------------------------------------------------------------------ watch-on-change
WATCH = os.path.join(STATE_DIR, "watch.json")
BASELINE = os.path.join(STATE_DIR, "baseline.xml")     # the configuration kept as reference (0600, like /conf/backup)
LOCK = os.path.join(STATE_DIR, "watch.lock")
SETTLE = 90                                     # seconds without a new save before a change is analysed
SETTLE_MAX = 900                                # ...but never wait longer than this
WAIT_DONE = 600                                 # seconds to wait for the analysis
MAX_CHANGES = 60
REVISION_RE = re.compile(rb"<revision>.*?</revision>", re.S)


def fingerprint(data):
    """SHA-256 of a configuration without its <revision> block: saving without changing anything is not a change."""
    return hashlib.sha256(REVISION_RE.sub(b"", data)).hexdigest()


def _flat(data):
    """{path: value} of the leaves of a configuration, secrets already replaced. MVC items are named by their uuid,
    so that a rule moved or added does not make every following rule look changed."""
    out = {}

    def walk(el, path):
        seen = {}
        for c in el:
            tag = _local(c.tag)
            if tag == "revision":
                continue
            if c.get("uuid"):
                key = f"{tag}[{c.get('uuid')[:8]}]"
            else:
                seen[tag] = seen.get(tag, 0) + 1
                key = f"{tag}[{seen[tag]}]" if seen[tag] > 1 else tag
            here = f"{path}/{key}" if path else key
            if len(c):
                walk(c, here)
            else:
                out[here] = (c.text or "").strip()
    walk(ET.fromstring(data), "")
    return out


ITEM_RE = re.compile(r"^(.*?\[[0-9a-f]{8}\])/")


def _summary(fields):
    """One line for an item added or removed whole: its non-empty fields, description first."""
    order = sorted(fields, key=lambda k: (k not in ("description", "descr"), k))
    return "; ".join(f"{k}={fields[k]}" for k in order if fields[k])[:200]


def changes(old, new):
    """What changed between two configurations, as [{path, before, after}], secrets never shown. An item (rule,
    alias…) added or removed whole is one line; a field that only appears empty is not a change."""
    a = _flat(sanitise(old, identity=False)[0])
    b = _flat(sanitise(new, identity=False)[0])
    diff = [k for k in sorted(set(a) | set(b)) if a.get(k) != b.get(k) and not (
        (k not in a and b.get(k) == "") or (k not in b and a.get(k) == ""))]
    whole = {}
    for k in diff:                                   # items whose every field is new (or gone)
        m = ITEM_RE.match(k)
        if m:
            item = m.group(1)
            if item not in whole:
                ka = [x for x in a if x.startswith(item + "/")]
                kb = [x for x in b if x.startswith(item + "/")]
                whole[item] = "added" if not ka else "removed" if not kb else None
    out, done = [], set()
    for k in diff:
        m = ITEM_RE.match(k)
        item = m.group(1) if m else None
        if item and whole.get(item):
            if item in done:
                continue
            done.add(item)
            side = b if whole[item] == "added" else a
            fields = {x[len(item) + 1:]: side[x] for x in side if x.startswith(item + "/")}
            text = _summary(fields)
            out.append({"path": item, "before": None if whole[item] == "added" else text,
                        "after": text if whole[item] == "added" else None})
        else:
            out.append({"path": k, "before": None if k not in a else a[k][:120],
                        "after": None if k not in b else b[k][:120]})
    return out[:MAX_CHANGES], len(out)


def _watch_state():
    try:
        with open(WATCH, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return {}


def _keep_baseline(data, w):
    _write(BASELINE, data)
    w["baseline"] = fingerprint(data)
    w["baseline_time"] = time.time()


def _day(t):
    return time.strftime("%Y-%m-%d", time.gmtime(t))


def _wait(aid, now, sleep):
    """The analysis once done or failed, or its last known state after WAIT_DONE seconds."""
    deadline, res = now() + WAIT_DONE, None
    while now() < deadline:
        res = next((a for a in status()["analyses"] if a["id"] == aid), None)
        if res and res["status"] in ("done", "failed"):
            break
        sleep(5)
    return res


def _zen_digest(summary):
    return (summary.get("zenarmor") or {}).get("digest", "")


def _reference_score(w, res, now, sleep, zen=""):
    """The score the new one is compared with: the kept configuration's, by the same server version. A server update
    adds checks, and its CVE data change daily: either lowers the score of a configuration nobody touched. The kept
    configuration is then analysed again, without e-mail, and that analysis deleted. If it cannot be, the old score
    is used: better a doubtful alert than a missed one.
    Same thing when Zenarmor's settings, or the option that joins them, changed since (`zen`, their digest): both
    configurations are then scored with the Zenarmor settings of now. The alert is about the configuration only, the
    one thing "go back" can restore."""
    before, after = w.get("baseline_score"), res.get("score")
    if before is None or after is None:
        return before
    same = res.get("engine") == w.get("baseline_engine") and zen == w.get("baseline_zen", "")
    if same and (after >= before or w.get("baseline_day") == _day(now())):
        return before
    sent = None
    try:
        with open(BASELINE, "rb") as fh:
            summary = prepare(fh.read())
        sent = send(summary["sha256"], auto=True, notify=False)["id"]
        ref = _wait(sent, now, sleep)
        if ref and ref["status"] == "done" and ref.get("score") is not None and ref.get("engine") == res.get("engine"):
            before = w["baseline_score"] = ref["score"]
            w["baseline_engine"], w["baseline_day"] = ref.get("engine"), _day(now())
            w["baseline_zen"] = _zen_digest(summary)
    except (OSError, ValueError, ET.ParseError):         # HTTPError (daily quota…) is an OSError
        pass
    if not sent and os.path.exists(PENDING):
        os.remove(PENDING)                               # refused: the copy of the reference does not linger
    if sent:
        try:
            delete(sent, forget=True)
        except (OSError, ValueError):
            pass                                         # stays in the list, can be deleted from the page
    return before


def watch(settle=False, now=time.time, sleep=time.sleep):
    """One round of watch-on-change (cron every 15 minutes, and the config hook after each save).
    Unchanged configuration: nothing. Changed: the sanitised copy is sent, the score compared with the last one."""
    cfg = settings()
    if not cfg["watch"]:
        return {"status": "off"}
    if not re.match(r"^rs_[A-Za-z0-9_-]{30,80}$", cfg["apikey"]):
        return {"status": "no_key"}
    os.makedirs(STATE_DIR, mode=0o700, exist_ok=True)
    lock = open(LOCK, "w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        return {"status": "busy"}                # another round runs: it will see this change too
    try:
        start = now()
        while settle and now() - os.path.getmtime(CONFIG) < SETTLE and now() - start < SETTLE_MAX:
            sleep(15)                            # the administrator is still saving: wait until it settles
        with open(CONFIG, "rb") as fh:
            data = fh.read()
        w = _watch_state()
        fp = fingerprint(data)
        if fp == w.get("last"):
            return {"status": "unchanged"}
        if not settle and now() - os.path.getmtime(CONFIG) < SETTLE:
            return {"status": "settling"}
        if "baseline" not in w:                  # first round: this configuration is the reference
            _keep_baseline(data, w)
        try:
            summary = prepare(data)
        except ValueError as e:                  # shown on the page: otherwise the watch would stop in silence
            w["error"] = str(e)
            _write(WATCH, json.dumps(w))
            raise
        zen = _zen_digest(summary)
        try:
            st = send(summary["sha256"], auto=True)
        except urllib.error.HTTPError as e:
            w["error"] = f"server answered {e.code}"
            _write(WATCH, json.dumps(w))
            raise
        w.pop("error", None)
        w["last"], w["last_id"], w["last_time"] = fp, st["id"], now()
        _write(WATCH, json.dumps(w))
        res = _wait(st["id"], now, sleep)
        if not res or res["status"] != "done":
            return {"status": res["status"] if res else "unknown", "id": st["id"]}
        w = _watch_state()
        after = res.get("score")
        # this configuration is the kept one (first round, or undone by hand): nothing to compare
        before = after if fp == w.get("baseline") else _reference_score(w, res, now, sleep, zen)
        if before is not None and after is not None and after < before:
            w["alert"] = {"id": st["id"], "before": before, "after": after, "grade": res.get("grade"),
                          "time": now(), "notify": res.get("notify"), "engine": res.get("engine"), "zen": zen}
        else:                                    # no drop (or back to the reference): this one becomes the reference
            w.pop("alert", None)
            _keep_baseline(data, w)
            w["baseline_score"], w["baseline_engine"], w["baseline_day"] = after, res.get("engine"), _day(now())
            w["baseline_zen"] = zen
        _write(WATCH, json.dumps(w))
        return {"status": "analysed", "id": st["id"], "before": before, "after": after, "alert": "alert" in w}
    finally:
        fcntl.flock(lock, fcntl.LOCK_UN)
        lock.close()


def watchstate():
    w = _watch_state()
    out = {"watch": settings()["watch"], "last_time": w.get("last_time"), "last_id": w.get("last_id"),
           "baseline_time": w.get("baseline_time"), "error": w.get("error")}
    if "alert" in w:
        out["alert"] = w["alert"]
        try:
            with open(BASELINE, "rb") as fh, open(CONFIG, "rb") as cur:
                out["changes"], out["changes_total"] = changes(fh.read(), cur.read())
        except (OSError, ValueError, ET.ParseError):
            out["changes"], out["changes_total"] = [], 0
    return out


def keep():
    """The administrator keeps the change: the alert goes and the current configuration becomes the reference."""
    w = _watch_state()
    alert = w.pop("alert", None)
    with open(CONFIG, "rb") as fh:
        _keep_baseline(fh.read(), w)
    if alert:
        w["baseline_score"], w["baseline_engine"] = alert["after"], alert.get("engine")
        w["baseline_day"] = _day(alert["time"])
        w["baseline_zen"] = alert.get("zen", "")
    _write(WATCH, json.dumps(w))
    return {"status": "kept"}


PLAN = os.path.join(STATE_DIR, "plan.json")      # the last change plan fetched, read by the rule changes page
UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
MAX_PLAN_ITEMS = 200
# 0.15.0: the public keys of the Kashef server that signs change plans (Ed25519 + ML-DSA-65), shipped in the package
PLAN_KEYS = "/usr/local/etc/kashef/plan_keys.json"     # src/etc/kashef/ of the package (scripts/ must be executables)
PLAN_DOMAIN = b"kashef-change-plan-v1\x00"
PLAN_ALG = "ed25519+ml-dsa-65"


def plan_verify(res, now=None):
    """Refuses (ValueError) a plan that is not signed by a pinned Kashef key with both Ed25519 and ML-DSA-65, or whose
    validity is over. A compromised server or anyone in between cannot have a plan applied here. Fails closed: no key
    file, no cryptography module, an unknown algorithm: refused."""
    import base64
    import datetime
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa
    except ImportError:
        raise ValueError("the change plan cannot be verified on this firewall (cryptography module missing)")
    sig = res.get("signature") if isinstance(res, dict) else None
    if not isinstance(sig, dict) or sig.get("v") != 1 or sig.get("alg") != PLAN_ALG:
        raise ValueError("the change plan is not signed by Kashef: refused")
    try:
        with open(PLAN_KEYS) as fh:
            pinned = json.load(fh)
    except (OSError, ValueError):
        raise ValueError("the Kashef signing keys of this package cannot be read: plan refused")
    key = next((x for x in pinned if isinstance(x, dict) and x.get("kid") == sig.get("kid")), None)
    if key is None:
        raise ValueError("the change plan is signed by an unknown key: refused")
    body = {k: v for k, v in res.items() if k != "signature"}
    msg = PLAN_DOMAIN + json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
    try:
        ed25519.Ed25519PublicKey.from_public_bytes(base64.b64decode(key["ed25519"])).verify(
            base64.b64decode(sig["ed25519"]), msg)
        mldsa.MLDSA65PublicKey.from_public_bytes(base64.b64decode(key["ml_dsa_65"])).verify(
            base64.b64decode(sig["ml_dsa_65"]), msg)
    except (InvalidSignature, ValueError, KeyError, TypeError):
        raise ValueError("the change plan's signature is not valid: refused")
    now = now or datetime.datetime.now(datetime.timezone.utc)
    try:
        exp = datetime.datetime.fromisoformat(str(res["expires_at"]).replace("Z", "+00:00"))
        iss = datetime.datetime.fromisoformat(str(res["issued_at"]).replace("Z", "+00:00"))
    except (KeyError, ValueError):
        raise ValueError("the change plan has no validity period: refused")
    if now > exp or iss > now + datetime.timedelta(minutes=10):
        raise ValueError("the change plan has expired (or this firewall's clock is wrong): fetch it again")


def plan_clean(res, dev):
    """The server's change plan, kept only as far as it is well formed: this firewall's, OPNsense, disable or delete of a
    rule named by its UUID. The page checks each change against the configuration again before showing it."""
    if not isinstance(res, dict) or res.get("firewall_external_id") != dev or res.get("vendor") != "opnsense":
        raise ValueError("the change plan is not this firewall's")

    def s(v, n):
        return v[:n] if isinstance(v, str) else ""
    items = []
    for it in res.get("items") or []:
        if not isinstance(it, dict):
            continue
        ch = [{"op": c["op"], "uuid": c["uuid"].lower(), "why": s(c.get("why"), 16), "action": s(c.get("action"), 16),
               "interface": s(c.get("interface"), 200), "description": s(c.get("description"), 200)}
              for c in it.get("changes") or [] if isinstance(c, dict) and c.get("op") in ("disable", "delete")
              and isinstance(c.get("uuid"), str) and UUID_RE.match(c["uuid"].lower())]
        if ch:
            items.append({"finding": s(it.get("finding"), 80), "check": s(it.get("check"), 40),
                          "severity": s(it.get("severity"), 16), "title": s(it.get("title"), 300),
                          "summary": s(it.get("summary"), 300), "changes": ch[:500]})
    return {"analysis": s(res.get("analysis"), 40), "analysed_at": s(res.get("analysed_at"), 40),
            "fetched": int(time.time()), "items": items[:MAX_PLAN_ITEMS]}


def plan():
    """Fetches the rule changes Kashef proposes for this firewall. Nothing is changed here: the administrator chooses
    on the page, which checks each rule again, keeps a copy of the configuration and rolls back unless confirmed."""
    cfg = settings()
    dev = device_id()
    try:
        res = _request(cfg, "GET", f"/api/v1/devices/{dev}/change-plan")
    except urllib.error.HTTPError as e:
        if e.code in (404, 409):                         # never analysed, or no finished analysis yet
            _write(PLAN, json.dumps({"fetched": int(time.time()), "items": []}))
            return {"status": "none"}
        if e.code == 403:
            return {"error": "this API key cannot fetch change plans: request a key from this page"}
        raise
    plan_verify(res)                                  # 0.15.0: signed by Kashef, both halves, still valid
    out = plan_clean(res, dev)
    _write(PLAN, json.dumps(out))
    return {"status": "ok", "items": len(out["items"])}


def reverted():
    """Called once the GUI restored the reference configuration: the alert goes; the next round analyses it."""
    w = _watch_state()
    w.pop("alert", None)
    _write(WATCH, json.dumps(w))
    return {"status": "reverted"}


def main(argv):
    try:
        if argv[:1] == ["prepare"]:
            out = prepare()
        elif argv[:1] == ["send"] and len(argv) == 2:
            out = send(argv[1])
        elif argv[:1] == ["status"]:
            out = status()
        elif argv[:1] == ["delete"] and len(argv) == 2:
            out = delete_many(argv[1]) if "," in argv[1] else delete(argv[1])
        elif argv[:1] == ["info"]:
            out = info()
        elif argv[:1] == ["keyrequest"] and len(argv) == 4:
            out = keyrequest(*argv[1:])
        elif argv[:1] == ["keystatus"]:
            out = keystatus()
        elif argv[:1] == ["keydone"]:
            out = keydone()
        elif argv[:1] == ["watch"]:
            out = watch(settle="--settle" in argv[1:])
        elif argv[:1] == ["watchstate"]:
            out = watchstate()
        elif argv[:1] == ["keep"]:
            out = keep()
        elif argv[:1] == ["reverted"]:
            out = reverted()
        elif argv[:1] == ["plan"]:
            out = plan()
        elif argv[:1] == ["enrol"]:
            out = enrol()
        elif argv[:1] == ["enrolstatus"]:
            out = enrolstatus()
        elif argv[:1] == ["enrolforget"]:
            out = enrolforget()
        else:
            out = {"error": "usage: kashef.py prepare | send <sha256> | status | delete <id> | info | keyrequest E N O | "
                            "keystatus | keydone | watch [--settle] | watchstate | keep | reverted | plan | enrol | "
                            "enrolstatus | enrolforget"}
    except urllib.error.HTTPError as e:
        detail = e.read(2000).decode("utf-8", "replace")
        try:
            code = json.loads(detail).get("error")              # e.g. rate_limited, mail_unavailable
        except ValueError:
            code = None
        out = {"error": f"server answered {e.code}", "detail": detail, "code": code}
    except (OSError, ValueError, ET.ParseError) as e:
        out = {"error": str(e)}
    print(json.dumps(out))


if __name__ == "__main__":
    main(sys.argv[1:])
