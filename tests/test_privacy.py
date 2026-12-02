"""What the plugin sends besides the configuration follows the same choice: with identity pseudonymised, the host
name stays on the firewall (security review of 2 December 2026)."""
import base64
import importlib.util
import json
import os
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(os.path.dirname(HERE), "security", "kashef", "src", "opnsense", "scripts", "OPNsense", "Kashef", "kashef.py")


def b64(s):
    return base64.urlsafe_b64encode(s.encode()).decode().rstrip("=")


class KeyRequestPrivacy(unittest.TestCase):
    def body(self, identity):
        d = tempfile.mkdtemp()
        spec = importlib.util.spec_from_file_location("kashef_plugin_privacy", SCRIPT)
        k = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(k)
        k.STATE_DIR = f"{d}/state"
        k.KEYREQ, k.KEYPENDING = (os.path.join(k.STATE_DIR, n) for n in ("keyreq.json", "apikey.pending"))
        conf = f"{d}/config.xml"
        with open(conf, "w", encoding="utf-8") as fh:
            fh.write("<opnsense><system><hostname>fw-client-secret-site</hostname></system><OPNsense><kashef>"
                     f"<server>https://kashef.example</server><identity>{identity}</identity></kashef></OPNsense></opnsense>")
        sent = []
        k._public = lambda cfg, method, path, data=None, headers=None: sent.append(json.loads(data)) or {"id": "kr_" + "0" * 16}
        k.keyrequest(b64("admin@example.org"), b64("Admin"), b64("Lab"), conf)
        return json.dumps(sent[0])

    def test_hostname_withheld_when_pseudonymised(self):
        """Given identity pseudonymised, when a key is requested, then the host name is not in what is sent."""
        self.assertNotIn("fw-client-secret-site", self.body("1"))

    def test_hostname_sent_when_user_keeps_identity(self):
        self.assertIn("fw-client-secret-site", self.body("0"))


if __name__ == "__main__":
    unittest.main()
