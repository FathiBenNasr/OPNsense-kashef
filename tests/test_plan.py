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


def plugin(answer):
    spec = importlib.util.spec_from_file_location("kashef_plugin_plan", SCRIPT)
    k = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(k)
    d = tempfile.mkdtemp()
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


if __name__ == "__main__":
    unittest.main()
