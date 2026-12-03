"""Automatic rules (default deny, anti-lockout, bogons…) joined to the reviewed copy (Raqib, KASHEF_API.md §4 quinquies):
filterlog names them by a label that config.xml does not hold. Only label, action, interfaces, direction, log flag and
the description travel — never an address, port or table of the pf ruleset."""
import importlib.util
import os
import unittest
import xml.etree.ElementTree as ET

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(os.path.dirname(HERE), "security", "kashef", "src", "opnsense", "scripts", "OPNsense", "Kashef", "kashef.py")
spec = importlib.util.spec_from_file_location("kashef_plugin_auto", SCRIPT)
k = importlib.util.module_from_spec(spec)
spec.loader.exec_module(k)

# Shapes of real OPNsense 26.7 rules.debug lines; addresses, ports and tables are fictitious.
RULES_DEBUG = """
table <sshlockout> persist
block in log inet from {any} to {any} label "02f4bab031b57d1e30553ce08e0ec131" # Default deny / state violation rule
block in log inet6 from {any} to {any} label "02f4bab031b57d1e30553ce08e0ec131" # Default deny / state violation rule
pass in quick on vtnet0 inet proto tcp from {any} to {(vtnet0)} port {443 22} keep state label "bf9254f32ad6a48c37a870c1f20c730e" # anti-lockout rule
block in log quick on vtnet1 inet from {10.0.0.0/8} to {any} label "8ff42764250ca27d6f73b77c38c13a1f" # Block private networks from WAN_OO
block in log quick on vtnet2 inet from {172.16.0.0/12} to {any} label "8ff42764250ca27d6f73b77c38c13a1f" # Block private networks from WAN_OO
pass out log route-to ( vtnet1 198.51.100.1 ) from {(vtnet1)} to {!(vtnet1:network)} keep state label "ff526136cf90c940ca1f0f53426ecd10" # let out anything from firewall host itself (force gw)
block in log quick proto tcp from <sshlockout> to {(self)} port {22} label "853e2f36dc84c18b8b19eb9211f2036f" # sshlockout
pass in quick on vtnet0 inet from {192.0.2.0/24} to {any} keep state label "5c3e1d2a-0b4f-4c6d-8e9f-0123456789ab" # user rule (MVC)
block in quick on vtnet0 label "0b032d1b0b032d1b0b032d1b0b032d1b"
"""

CONFIG = b"<opnsense><system><hostname>fw-1</hostname></system><filter/></opnsense>"


class AutoRules(unittest.TestCase):
    def test_parsed(self):
        rules = {r["label"]: r for r in k.auto_rules(RULES_DEBUG)}
        self.assertEqual(6, len(rules))                        # one entry per label; the MVC UUID label is left out
        self.assertNotIn("5c3e1d2a-0b4f-4c6d-8e9f-0123456789ab", rules)
        deny = rules["02f4bab031b57d1e30553ce08e0ec131"]
        self.assertEqual(("block", "in", True, [], "Default deny / state violation rule"),
                         (deny["action"], deny["direction"], deny["log"], deny["interfaces"], deny["descr"]))
        self.assertEqual(["vtnet1", "vtnet2"], rules["8ff42764250ca27d6f73b77c38c13a1f"]["interfaces"])
        lock = rules["bf9254f32ad6a48c37a870c1f20c730e"]
        self.assertEqual(("pass", False, ["vtnet0"]), (lock["action"], lock["log"], lock["interfaces"]))
        self.assertEqual("out", rules["ff526136cf90c940ca1f0f53426ecd10"]["direction"])
        self.assertEqual("", rules["0b032d1b0b032d1b0b032d1b0b032d1b"]["descr"])

    def test_joined_to_the_copy_without_addresses(self):
        out, summary = k.sanitise(CONFIG, identity=True, automatic=k.auto_rules(RULES_DEBUG))
        self.assertEqual(6, summary["automatic_rules"])
        text = out.decode()
        for leak in ("10.0.0.0", "198.51.100.1", "172.16.0.0", "sshlockout>", "port", "443"):
            self.assertNotIn(leak, text)
        el = ET.fromstring(out).find("kashef_auto_rules/rule[@label='8ff42764250ca27d6f73b77c38c13a1f']")
        self.assertEqual(("block", "in", "vtnet1,vtnet2", "1", "Block private networks from WAN_OO"),
                         (el.get("action"), el.get("direction"), el.get("interface"), el.get("log"), el.text))

    def test_descriptions_pseudonymised_with_the_rest(self):
        out, _ = k.sanitise(CONFIG, descriptions=True, automatic=k.auto_rules(RULES_DEBUG))
        self.assertNotIn("WAN_OO", out.decode())

    def test_no_ruleset_no_section(self):
        out, summary = k.sanitise(CONFIG, automatic=None)
        self.assertIsNone(ET.fromstring(out).find("kashef_auto_rules"))
        self.assertEqual(0, summary["automatic_rules"])

    def test_bounded(self):
        many = "\n".join(f'block in label "{i:032x}" # r' for i in range(k.MAX_AUTO_RULES + 50))
        self.assertEqual(k.MAX_AUTO_RULES, len(k.auto_rules(many)))


if __name__ == "__main__":
    unittest.main()
