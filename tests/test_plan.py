"""Change plan fetched from Kashef (0.12.0): only this firewall's plan, only disable or delete of a rule named by its
UUID, nothing else kept; a community key or an unknown device changes nothing."""
import importlib.util
import io
import json
import os
import tempfile
import unittest
import urllib.error

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(os.path.dirname(HERE), "security", "kashef", "src", "opnsense", "scripts", "OPNsense", "Kashef",
                      "kashef.py")
U1 = "11111111-1111-4111-8111-111111111111"


def _keys():
    """A test signer, the same scheme as Kashef's app/plansign.py (keys made here, never the real ones)."""
    import base64
    import hashlib
    from cryptography.hazmat.primitives import serialization as s
    from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa
    ed, ml = ed25519.Ed25519PrivateKey.generate(), mldsa.MLDSA65PrivateKey.generate()
    raw = s.Encoding.Raw, s.PublicFormat.Raw
    e, m = ed.public_key().public_bytes(*raw), ml.public_key().public_bytes(*raw)
    pub = {"kid": hashlib.sha256(e + m).hexdigest()[:16], "ed25519": base64.b64encode(e).decode(),
           "ml_dsa_65": base64.b64encode(m).decode()}
    return ed, ml, pub


ED, ML, PUB = _keys()


def sign(doc, hours=24, key=None):
    import base64
    import datetime
    if not isinstance(doc, dict):
        return doc
    ed, ml, pub = key or (ED, ML, PUB)
    now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    doc = dict(doc, issued_at=(now - datetime.timedelta(hours=24 - hours)).isoformat().replace("+00:00", "Z"),
               expires_at=(now + datetime.timedelta(hours=hours)).isoformat().replace("+00:00", "Z"))
    msg = b"kashef-change-plan-v1\x00" + json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
    doc["signature"] = {"v": 1, "alg": "ed25519+ml-dsa-65", "kid": pub["kid"],
                        "ed25519": base64.b64encode(ed.sign(msg)).decode(),
                        "ml_dsa_65": base64.b64encode(ml.sign(msg)).decode()}
    return doc


def plugin(answer, signed=True):
    spec = importlib.util.spec_from_file_location("kashef_plugin_plan", SCRIPT)
    k = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(k)
    d = tempfile.mkdtemp()
    k.PLAN_KEYS = os.path.join(d, "plan_keys.json")
    with open(k.PLAN_KEYS, "w") as fh:
        json.dump([PUB], fh)
    if signed and not isinstance(answer, int):
        answer = sign(answer)
    k.STATE_DIR, k.PLAN = d, os.path.join(d, "plan.json")
    k.device_id = lambda *a, **kw: "opnsense-0123456789abcdef"
    k.settings = lambda path=None: {"server": "https://kashef.example", "apikey": "rs_" + "x" * 40}
    k.calls = []

    def fake(cfg, method, path, body=None, headers=None, raw=False):
        k.calls.append((method, path))
        if isinstance(answer, int):
            raise urllib.error.HTTPError(path, answer, "x", {}, io.BytesIO(b"{}"))
        return answer
    k._request = fake
    return k


def plan(**over):
    base = {"firewall_external_id": "opnsense-0123456789abcdef", "vendor": "opnsense", "analysis": "an_1",
            "items": [{"finding": "f1", "check": "cleanup", "title": "T", "summary": "S",
                       "changes": [{"op": "delete", "uuid": U1.upper(), "action": "pass", "interface": "lan"},
                                   {"op": "setRule", "uuid": U1, "action": "pass"},
                                   {"op": "disable", "uuid": "../../etc/passwd"}]}]}
    base.update(over)
    return base


class Plan(unittest.TestCase):
    def test_kept_only_well_formed(self):
        k = plugin(plan())
        self.assertEqual(k.plan(), {"status": "ok", "items": 1})
        self.assertEqual(k.calls, [("GET", "/api/v1/devices/opnsense-0123456789abcdef/change-plan")])
        with open(k.PLAN) as fh:
            p = json.load(fh)
        self.assertEqual([(c["op"], c["uuid"]) for c in p["items"][0]["changes"]], [("delete", U1)])
        self.assertEqual(oct(os.stat(k.PLAN).st_mode & 0o777), "0o600")

    def test_another_firewalls_plan_refused(self):
        for bad in (plan(firewall_external_id="opnsense-ffffffffffffffff"), plan(vendor="fortigate"), [1]):
            k = plugin(bad)
            self.assertIn("error", json.loads(self._out(k)))
            self.assertFalse(os.path.exists(k.PLAN))

    def _out(self, k):
        import contextlib
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            k.main(["plan"])
        return buf.getvalue()

    def test_unknown_device_empties_the_plan(self):
        k = plugin(404)
        self.assertEqual(k.plan(), {"status": "none"})
        with open(k.PLAN) as fh:
            self.assertEqual(json.load(fh)["items"], [])

    def test_community_key(self):
        k = plugin(403)
        self.assertIn("request a key", k.plan()["error"])
        self.assertFalse(os.path.exists(k.PLAN))


    def test_signature_required(self):
        """0.15.0: unsigned, altered, foreign-key, expired: refused, nothing written."""
        import base64
        cases = {"unsigned": plan()}
        alt = sign(plan())
        alt["items"][0]["changes"].append({"op": "delete", "uuid": "22222222-2222-4222-8222-222222222222"})
        cases["altered"] = alt
        for half in ("ed25519", "ml_dsa_65"):
            b = sign(plan())
            raw = bytearray(base64.b64decode(b["signature"][half]))
            raw[3] ^= 1
            b["signature"][half] = base64.b64encode(bytes(raw)).decode()
            cases["half " + half] = b
        cases["other key"] = sign(plan(), key=_keys())
        cases["expired"] = sign(plan(), hours=-1)
        for name, doc in cases.items():
            k = plugin(doc, signed=False)
            out = json.loads(self._out(k))
            self.assertIn("error", out, name)
            self.assertIn("refused" if name != "expired" else "expired", out["error"], name)
            self.assertFalse(os.path.exists(k.PLAN), name)

    def test_no_pinned_keys_refuses(self):
        k = plugin(plan())
        os.remove(k.PLAN_KEYS)
        self.assertIn("cannot be read", json.loads(self._out(k))["error"])

    def test_packaged_keys_well_formed(self):
        with open(os.path.join(os.path.dirname(HERE), "security", "kashef", "src", "etc", "kashef", "plan_keys.json")) as fh:
            keys = json.load(fh)
        self.assertTrue(keys and all(len(x["kid"]) == 16 and x["ed25519"] and x["ml_dsa_65"] for x in keys))


if __name__ == "__main__":
    unittest.main()
