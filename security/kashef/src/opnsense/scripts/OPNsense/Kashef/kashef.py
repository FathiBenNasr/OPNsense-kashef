#!/usr/local/bin/python3
"""Kashef plugin backend (called by configd): prepare a sanitised copy of the configuration, send it to a Kashef
server once the administrator has reviewed it, follow the analysis, fetch the report, delete it from the server.

    kashef.py prepare            sanitised copy of /conf/config.xml -> /var/db/kashef/pending.xml, JSON summary
    kashef.py send <sha256>      sends pending.xml, only if its SHA-256 is the one the administrator reviewed
    kashef.py status             follows the analysis; fetches the HTML report when it is ready
    kashef.py delete             deletes the analysis on the server and every local file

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

CONFIG = "/conf/config.xml"
STATE_DIR = "/var/db/kashef"
PENDING = os.path.join(STATE_DIR, "pending.xml")
STATE = os.path.join(STATE_DIR, "state.json")
REPORT = os.path.join(STATE_DIR, "report.pdf")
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


def sanitise(data, identity=True, descriptions=False):
    """-> (sanitised XML bytes, summary dict). Raises ValueError for something that is not an OPNsense config."""
    if len(data) > MAX_BYTES * 4:
        raise ValueError("configuration too large")
    if re.search(rb"<!DOCTYPE|<!ENTITY", data[:4096]):
        raise ValueError("DTD or entity declarations are not accepted")
    root = ET.fromstring(data)
    if _local(root.tag) not in ("opnsense", "pfsense"):
        raise ValueError("not an OPNsense configuration")
    removed, pseud = {}, Pseudonyms()
    count = lambda k: removed.__setitem__(k, removed.get(k, 0) + 1)  # noqa: E731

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
    out = ET.tostring(root, encoding="utf-8", xml_declaration=True)
    if len(out) > MAX_BYTES:
        raise ValueError(f"sanitised configuration over {MAX_BYTES // (1024 * 1024)} MB")
    return out, {"removed": dict(sorted(removed.items())), "sha256": hashlib.sha256(out).hexdigest(),
                 "size": len(out), "identity": identity, "descriptions": descriptions}


# ------------------------------------------------------------------ settings and state
def settings(path=None):
    r = ET.parse(path or CONFIG).getroot().find("OPNsense/kashef")
    get = lambda k, d="": ((r.find(k).text or d) if r is not None and r.find(k) is not None else d).strip()  # noqa: E731
    return {"server": get("server", "https://kashef.convergent.tn").rstrip("/"), "apikey": get("apikey"),
            "language": get("language", "en"), "identity": get("identity", "1") == "1",
            "descriptions": get("descriptions", "0") == "1"}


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
                                 headers={"Authorization": "Bearer " + cfg["apikey"], "User-Agent": "os-kashef",
                                          **(headers or {})})
    with urllib.request.urlopen(req, timeout=60, context=ssl.create_default_context()) as r:
        data = r.read(60 * 1024 * 1024)
    return data if raw else (json.loads(data) if data else {})


# ------------------------------------------------------------------ actions
def prepare():
    cfg = settings()
    with open(CONFIG, "rb") as fh:
        out, summary = sanitise(fh.read(), cfg["identity"], cfg["descriptions"])
    _write(PENDING, out)
    summary["preview"] = out.decode("utf-8", "replace")
    return summary


def send(reviewed_sha):
    cfg = settings()
    with open(PENDING, "rb") as fh:
        data = fh.read()
    if not re.match(r"^[0-9a-f]{64}$", reviewed_sha or "") or not hmac.compare_digest(hashlib.sha256(data).hexdigest(), reviewed_sha):
        raise ValueError("the prepared copy changed since it was reviewed: prepare and review it again")
    boundary = uuid.uuid4().hex
    fields = [("device.external_id", "opnsense-plugin"), ("outputs", "pdf"), ("languages", cfg["language"])]
    parts = b"".join(f"--{boundary}\r\nContent-Disposition: form-data; name=\"{k}\"\r\n\r\n{v}\r\n".encode() for k, v in fields)
    parts += (f"--{boundary}\r\nContent-Disposition: form-data; name=\"config\"; filename=\"config.xml\"\r\n"
              "Content-Type: application/xml\r\n\r\n").encode() + data + f"\r\n--{boundary}--\r\n".encode()
    res = _request(cfg, "POST", "/api/v1/analyses", parts, {"Content-Type": f"multipart/form-data; boundary={boundary}"})
    st = {"id": res.get("id"), "sent": time.time(), "sha256": reviewed_sha, "status": res.get("status", "queued")}
    _write(STATE, json.dumps(st))
    os.remove(PENDING)                                   # the copy was sent: nothing sanitised lingers on disk
    return st


def status():
    cfg, st = settings(), _state()
    if not st.get("id"):
        return {"status": "none"}
    if st.get("status") == "done" and os.path.exists(REPORT):
        return st
    res = _request(cfg, "GET", f"/api/v1/analyses/{st['id']}")
    st["status"] = res.get("status", "unknown")
    if st["status"] == "done":
        pdf = next((f for f in res.get("files", []) if f.get("kind") == "pdf"), None)   # community keys: PDF only
        if pdf and re.match(r"^/api/v1/analyses/an_[0-9a-f]{24}/files/[A-Za-z0-9._-]+$", pdf.get("url", "")):
            body = _request(cfg, "GET", pdf["url"], raw=True)
            if not body.startswith(b"%PDF-"):
                raise ValueError("the server did not return a PDF report")
            _write(REPORT, body)
            st["score"] = (res.get("score") or {}).get("overall")
            st["grade"] = (res.get("score") or {}).get("grade")
            st["alerts"] = (res.get("score") or {}).get("alerts", [])
    elif st["status"] == "failed":
        st["error"] = res.get("error")
    _write(STATE, json.dumps(st))
    return st


def delete():
    cfg, st = settings(), _state()
    if st.get("id"):
        try:
            _request(cfg, "DELETE", f"/api/v1/analyses/{st['id']}")
        except urllib.error.HTTPError as e:
            if e.code != 404:
                raise
    for p in (STATE, REPORT, PENDING):
        try:
            os.remove(p)
        except FileNotFoundError:
            pass
    return {"status": "deleted"}


def main(argv):
    try:
        if argv[:1] == ["prepare"]:
            out = prepare()
        elif argv[:1] == ["send"] and len(argv) == 2:
            out = send(argv[1])
        elif argv[:1] == ["status"]:
            out = status()
        elif argv[:1] == ["delete"]:
            out = delete()
        else:
            out = {"error": "usage: kashef.py prepare | send <sha256> | status | delete"}
    except urllib.error.HTTPError as e:
        out = {"error": f"server answered {e.code}", "detail": e.read(2000).decode("utf-8", "replace")}
    except (OSError, ValueError, ET.ParseError) as e:
        out = {"error": str(e)}
    print(json.dumps(out))


if __name__ == "__main__":
    main(sys.argv[1:])
