"""The plugin's sanitiser: secrets removed, flags and findings kept, identity pseudonymised, nothing else changed."""
import importlib.util
import os
import unittest
import xml.etree.ElementTree as ET

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(os.path.dirname(HERE), "security", "kashef", "src", "opnsense", "scripts", "OPNsense", "Kashef", "kashef.py")
spec = importlib.util.spec_from_file_location("kashef_plugin", SCRIPT)
k = importlib.util.module_from_spec(spec)
spec.loader.exec_module(k)

CONF = b"""<?xml version="1.0"?>
<opnsense>
  <system>
    <hostname>fw-paris-01</hostname><domain>acme.internal</domain>
    <user><name>alice</name><password>$2y$11$SECRETHASHVALUE000000000000000000000000000000000000</password>
      <otp_seed>JBSWY3DPEHPK3PXP</otp_seed><apikeys><item><key>KEYKEYKEY</key><secret>$6$apisecret</secret></item></apikeys>
      <email>alice@acme.example</email></user>
    <ssh><enabled>enabled</enabled><passwordauth>1</passwordauth><permitrootlogin>1</permitrootlogin></ssh>
    <webgui><protocol>https</protocol></webgui>
  </system>
  <snmpd><rocommunity>public</rocommunity></snmpd>
  <OPNsense><netsnmp><general><community>Sup3rSecretComm</community></general></netsnmp>
    <IPsec><preSharedKeys><preSharedKey><ident>peer</ident><Key>MyPSKvalue123</Key></preSharedKey></preSharedKeys></IPsec>
    <wireguard><server><servers><server><privkey>wgPRIVATEKEY=</privkey><pubkey>wgPUBLIC=</pubkey></server></servers></server></wireguard>
  </OPNsense>
  <ca><descr>Root</descr><crt>LS0tLS1CRUdJTiBDRVJU</crt><prv>LS0tLS1CRUdJTiBQUklW</prv></ca>
  <dhcpd><lan><staticmap><mac>00:11:22:33:44:55</mac><hostname>printer-hr</hostname></staticmap></lan></dhcpd>
  <filter><rule><descr>Allow HR printer</descr><type>pass</type></rule></filter>
</opnsense>"""

SECRETS = [b"SECRETHASHVALUE", b"JBSWY3DPEHPK3PXP", b"KEYKEYKEY", b"apisecret", b"Sup3rSecretComm", b"MyPSKvalue123",
           b"wgPRIVATEKEY", b"LS0tLS1CRUdJTiBQUklW"]


class Sanitise(unittest.TestCase):
    def test_secrets_removed(self):
        out, summary = k.sanitise(CONF)
        for s in SECRETS:
            self.assertNotIn(s, out, s)
        self.assertIn("apikeys", summary["removed"])
        self.assertEqual(len(summary["sha256"]), 64)

    def test_findings_kept(self):
        out, _ = k.sanitise(CONF)
        root = ET.fromstring(out)
        self.assertEqual(root.find("system/ssh/passwordauth").text, "1")          # a flag, not a secret
        self.assertEqual(root.find("snmpd/rocommunity").text, "public")           # default community: a finding
        self.assertEqual(root.find("ca/crt").text, "LS0tLS1CRUdJTiBDRVJU")        # public certificate kept
        self.assertIn(b"wgPUBLIC=", out)
        self.assertEqual(root.find("filter/rule/descr").text, "Allow HR printer")  # descriptions kept by default

    def test_identity_pseudonymised(self):
        out, _ = k.sanitise(CONF, identity=True, descriptions=True)
        for s in (b"fw-paris-01", b"acme.internal", b"alice", b"00:11:22:33:44:55", b"printer-hr", b"Allow HR printer"):
            self.assertNotIn(s, out, s)
        root = ET.fromstring(out)
        self.assertEqual(root.find("system/user/name").text, "user1")
        self.assertTrue(root.find("dhcpd/lan/staticmap/mac").text.startswith("02:"))
        out2, _ = k.sanitise(CONF, identity=False)
        self.assertIn(b"fw-paris-01", out2)

    def test_addresses_in_any_field(self):
        """Given names pseudonymised, then no e-mail address leaves, whatever the field that holds it (0.8.2 let through
        those of Zenarmor's section of config.xml, with its customer number)."""
        conf = b"""<opnsense><OPNsense><Zenarmor><general><clientemail>Boss@acme.example</clientemail>
          <customerid>CUST-4242</customerid><CloudManagementUUID>11111111-2222</CloudManagementUUID></general>
          <dns><localDomain>corp.acme.example</localDomain></dns>
          <reports><mail><username>boss@acme.example</username><recipients>{"a":"it@acme.example","b":"boss@acme.example"}</recipients>
          <server>smtp.example</server></mail></reports></Zenarmor></OPNsense>
          <filter><rule><descr>asked by it@acme.example</descr></rule></filter></opnsense>"""
        out, s = k.sanitise(conf)
        for x in (b"acme", b"CUST-4242", b"11111111-2222"):
            self.assertNotIn(x, out.replace(b"Boss", b"boss"), x)
        r = ET.fromstring(out).find("OPNsense/Zenarmor")
        self.assertEqual("mail1@example.lan", r.findtext("general/clientemail"))
        self.assertEqual("mail1@example.lan", r.findtext("reports/mail/username"))       # same person, same pseudonym
        self.assertEqual('{"a":"mail2@example.lan","b":"mail1@example.lan"}', r.findtext("reports/mail/recipients"))
        self.assertEqual("smtp.example", r.findtext("reports/mail/server"))
        self.assertIn(b"boss@acme.example", k.sanitise(conf, identity=False)[0])

    def test_refuses(self):
        with self.assertRaises(ValueError):
            k.sanitise(b"<?xml version='1.0'?><!DOCTYPE x [<!ENTITY a 'b'>]><opnsense/>")
        with self.assertRaises(ValueError):
            k.sanitise(b"<profile/>")

    def test_send_requires_the_reviewed_copy(self):
        import tempfile
        d = tempfile.mkdtemp()
        k.STATE_DIR, k.PENDING, k.STATE = d, os.path.join(d, "pending.xml"), os.path.join(d, "state.json")
        cfgp = os.path.join(d, "config.xml")
        with open(cfgp, "wb") as fh:
            fh.write(b"<opnsense><OPNsense><kashef><server>https://kashef.example</server>"
                     b"<apikey>rs_" + b"a" * 40 + b"</apikey></kashef></OPNsense></opnsense>")
        k.CONFIG = cfgp
        k._write(k.PENDING, b"<opnsense/>")
        with self.assertRaises(ValueError):
            k.send("0" * 64)                                  # not the SHA-256 that was shown

    def test_server_must_be_https(self):
        with self.assertRaises(ValueError):
            k._request({"server": "http://kashef.example", "apikey": "rs_" + "a" * 40}, "GET", "/x")


if __name__ == "__main__":
    unittest.main()
