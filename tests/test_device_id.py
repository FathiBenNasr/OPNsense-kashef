"""Each firewall its own identifier at Kashef (0.6.0): before, every firewall sent "opnsense-plugin", so the
firewalls sharing a key became ONE device at Kashef — their evolution mixed, and the rule usage of the log analyser
could never reach their report."""
import hashlib
import importlib.util
import os
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(os.path.dirname(HERE), "security", "kashef", "src", "opnsense", "scripts", "OPNsense", "Kashef", "kashef.py")
U1, U2 = "4c4c4544-0042-3510-8031-b2c04f4e5a31", "564d1f7e-1b2c-9d3e-4f50-6a7b8c9d0e1f"


def plugin():
    spec = importlib.util.spec_from_file_location("kashef_plugin_devid", SCRIPT)
    k = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(k)
    d = tempfile.mkdtemp()
    k.STATE_DIR = d
    k.STATE, k.PENDING = os.path.join(d, "state.json"), os.path.join(d, "pending.xml")
    k.DEVICE_ID = os.path.join(d, "device_id")
    return k, d


def hostid(d, text):
    p = os.path.join(d, "hostid")
    with open(p, "w") as fh:
        fh.write(text)
    return p


class DeviceId(unittest.TestCase):
    def test_from_host_uuid_stable_distinct_opaque(self):
        k, d = plugin()
        a = k.device_id(hostid(d, U1 + "\n"))
        self.assertRegex(a, r"^opnsense-[0-9a-f]{16}$")
        self.assertEqual(a, k.device_id(hostid(d, U1.upper())))
        self.assertNotEqual(a, k.device_id(hostid(d, U2)))
        self.assertEqual("opnsense-" + hashlib.sha256(b"kashef-device:" + U1.encode()).hexdigest()[:16], a)
        self.assertNotIn(U1.replace("-", "")[:8], a)

    def test_without_host_uuid_random_once(self):
        k, d = plugin()
        for bad in (os.path.join(d, "missing"), hostid(d, "00000000-0000-0000-0000-000000000000"), hostid(d, "x; rm")):
            first = k.device_id(bad)
            self.assertRegex(first, r"^opnsense-[0-9a-f]{16}$")
            self.assertEqual(first, k.device_id(bad))                  # kept in the plugin's state
        with open(k.DEVICE_ID, "w") as fh:
            fh.write("opnsense-plugin")                                   # a tampered state is not trusted
        self.assertNotEqual("opnsense-plugin", k.device_id(os.path.join(d, "missing")))

    def test_sent_and_shown(self):
        k, d = plugin()
        k.HOSTID = hostid(d, U1)
        k.settings = lambda path=None: {"server": "https://kashef.example", "apikey": "rs_" + "x" * 40,
                                        "language": "en", "keep_summary": False}
        sent = []
        k._request = lambda cfg, m, p, body=None, headers=None, raw=False: sent.append(body) or {"id": "an_" + "1" * 24}
        with open(k.PENDING, "wb") as fh:
            fh.write(b"<opnsense/>")
        k.send(hashlib.sha256(b"<opnsense/>").hexdigest())
        self.assertIn(k.device_id().encode(), sent[0])
        self.assertNotIn(b"opnsense-plugin", sent[0])


if __name__ == "__main__":
    unittest.main()
