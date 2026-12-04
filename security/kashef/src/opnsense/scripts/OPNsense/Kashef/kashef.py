#!/usr/local/bin/python3
"""Kashef plugin backend (called by configd): prepare a sanitised copy of the configuration, send it to a Kashef
server once the administrator has reviewed it, follow the analysis, fetch the report, delete it from the server.

    kashef.py prepare            sanitised copy of /conf/config.xml -> /var/db/kashef/pending.xml, JSON summary
    kashef.py send <sha256>      sends pending.xml, only if its SHA-256 is the one the administrator reviewed
    kashef.py status             lists the analyses sent; fetches each PDF report when it is ready
    kashef.py delete <id>        deletes one analysis on the server and its report on the firewall
    kashef.py info               administrator e-mail and host name (to prefill the key request), request state
    kashef.py keyrequest E N O   asks the Kashef server for a community key (base64url e-mail, name, organisation)
    kashef.py keystatus          follows the key request; once approved, the key is kept in apikey.pending (0600)
    kashef.py keydone            forgets the request and the pending key (the GUI saved it in the settings)

Nothing leaves the firewall except on `send`, and `send` only sends the exact bytes shown by `prepare` (same
SHA-256). Secrets are removed before anything is written: password hashes, pre-shared keys, private keys, API
keys, OTP seeds, RADIUS / LDAP / SNMP / dynamic DNS secrets. Kashef does not need them. Only the Python standard
library is used.
"""
import hashlib
import hmac
import json
import os
import re
import secrets
import ssl
import sys
import time
import urllib.error
import urllib.request
import uuid
import xml.etree.ElementTree as ET

VERSION = "0.6.0"                               # = PLUGIN_VERSION of the Makefile (tests/test_version.py)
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
IDENTITY_TAGS = {"hostname", "domain", "email", "contact", "location", "fullname", "comment"}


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


def sanitise(data, identity=True, descriptions=False, automatic=None):
    """-> (sanitised XML bytes, summary dict). Raises ValueError for something that is not an OPNsense config."""
    if len(data) > MAX_BYTES * 4:
        raise ValueError("configuration too large")
    if re.search(rb"<!DOCTYPE|<!ENTITY", data[:4096]):
        raise ValueError("DTD or entity declarations are not accepted")
    root = ET.fromstring(data)
    if _local(root.tag) not in ("opnsense", "pfsense"):
        raise ValueError("not an OPNsense configuration")
    removed, pseud = {}, Pseudonyms()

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
                    el.text = {"hostname": pseud.of("host", text), "domain": "example.lan"}.get(tag, PLACEHOLDER)
                    count("identity:" + tag)
                elif tag == "name" and path[-1:] == ["user"]:
                    el.text = pseud.of("user", text)
                    count("identity:user")
                elif tag == "mac" and re.match(r"^[0-9A-Fa-f:.-]{12,17}$", text):
                    el.text = pseud.mac(text)
                    count("identity:mac")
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


# ------------------------------------------------------------------ settings and state
def settings(path=None):
    r = ET.parse(path or CONFIG).getroot().find("OPNsense/kashef")

    def get(k, d=""):
        el = r.find(k) if r is not None else None
        return ((el.text or d) if el is not None else d).strip()
    return {"server": get("server", "https://kashef.convergent.tn").rstrip("/"), "apikey": get("apikey"),
            "language": get("language", "en"), "identity": get("identity", "1") == "1",
            "descriptions": get("descriptions", "0") == "1", "keep_summary": get("keep_summary", "0") == "1"}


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


# ------------------------------------------------------------------ actions
def prepare():
    cfg = settings()
    with open(CONFIG, "rb") as fh:
        data = fh.read()
    try:
        with open(RULES_DEBUG, encoding="utf-8", errors="replace") as fh:
            automatic = auto_rules(fh.read())
    except OSError:
        automatic = None                                 # no pf ruleset yet: the copy goes without automatic rules
    out, summary = sanitise(data, cfg["identity"], cfg["descriptions"], automatic)
    _write(PENDING, out)
    summary["preview"] = out.decode("utf-8", "replace")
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


def send(reviewed_sha):
    cfg = settings()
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
    parts = b"".join(f"--{boundary}\r\nContent-Disposition: form-data; name=\"{k}\"\r\n\r\n{v}\r\n".encode() for k, v in fields)
    parts += (f"--{boundary}\r\nContent-Disposition: form-data; name=\"config\"; filename=\"config.xml\"\r\n"
              "Content-Type: application/xml\r\n\r\n").encode() + data + f"\r\n--{boundary}--\r\n".encode()
    res = _request(cfg, "POST", "/api/v1/analyses", parts, {"Content-Type": f"multipart/form-data; boundary={boundary}"})
    if not ID_RE.match(res.get("id") or ""):
        raise ValueError("the server did not return an analysis id")
    st = {"id": res["id"], "sent": time.time(), "sha256": reviewed_sha, "status": res.get("status", "queued")}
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
        elif st["status"] == "failed":
            st["error"] = res.get("error")
    if analyses:
        _save(analyses)
    out = [dict(st, report=os.path.exists(report_path(st["id"]))) for st in analyses]
    return {"analyses": out, "status": out[0]["status"] if out else "none"}


def delete(aid):
    """Deletes ONE analysis: on the Kashef server, its PDF on the firewall, and its line on the page."""
    path = report_path(aid)                              # validates the id
    cfg, analyses = settings(), _analyses()
    if aid not in {a["id"] for a in analyses}:
        raise ValueError("unknown analysis")
    try:                                                 # option off: the kept score and findings go too
        _request(cfg, "DELETE", f"/api/v1/analyses/{aid}" + ("" if cfg["keep_summary"] else "?forget=1"))
    except urllib.error.HTTPError as e:
        if e.code != 404:
            raise
    try:
        os.remove(path)
    except FileNotFoundError:
        pass
    _save([a for a in analyses if a["id"] != aid])
    return {"status": "deleted", "id": aid}


def main(argv):
    try:
        if argv[:1] == ["prepare"]:
            out = prepare()
        elif argv[:1] == ["send"] and len(argv) == 2:
            out = send(argv[1])
        elif argv[:1] == ["status"]:
            out = status()
        elif argv[:1] == ["delete"] and len(argv) == 2:
            out = delete(argv[1])
        elif argv[:1] == ["info"]:
            out = info()
        elif argv[:1] == ["keyrequest"] and len(argv) == 4:
            out = keyrequest(*argv[1:])
        elif argv[:1] == ["keystatus"]:
            out = keystatus()
        elif argv[:1] == ["keydone"]:
            out = keydone()
        else:
            out = {"error": "usage: kashef.py prepare | send <sha256> | status | delete <id> | info | keyrequest E N O | "
                            "keystatus | keydone"}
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
