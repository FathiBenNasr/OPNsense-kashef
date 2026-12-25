"""Raqib enrolment from the plugin (0.13.0): the key is made here and stays here (0600, in a 0700 folder), only a CSR
is sent; the certificate is installed only if it carries this key and the name asked for, whatever the server says."""
import importlib.util
import json
import os
import shutil
import subprocess
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(os.path.dirname(HERE), "security", "kashef", "src", "opnsense", "scripts", "OPNsense", "Kashef",
                      "kashef.py")
OPENSSL = shutil.which("openssl")
KEY = "rs_" + "k" * 40


def load(d):
    spec = importlib.util.spec_from_file_location("kashef_plugin_enrol", SCRIPT)
    k = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(k)
    k.STATE_DIR = os.path.join(d, "state")
    k.RAQIB_DIR = os.path.join(k.STATE_DIR, "raqib")
    k.OPENSSL = OPENSSL
    k.HOSTID = os.path.join(d, "hostid")
    with open(k.HOSTID, "w") as fh:
        fh.write("12345678-1234-1234-1234-123456789abc\n")
    k.CONFIG = os.path.join(d, "config.xml")
    with open(k.CONFIG, "w", encoding="utf-8") as fh:
        fh.write(f"<opnsense><system><hostname>stargate</hostname></system><OPNsense><kashef><apikey>{KEY}</apikey>"
                 f"</kashef></OPNsense></opnsense>")
    return k


class FakeRaqib:
    """Signs with a throw-away CA through openssl; `wrong` makes it misbehave."""
    def __init__(self, d, k, wrong=None):
        self.d, self.k, self.wrong, self.csr, self.status = d, k, wrong, None, "pending"
        run = lambda *a: subprocess.run([OPENSSL, *a], check=True, capture_output=True)   # noqa: E731
        run("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout",
            f"{d}/ca.key", "-out", f"{d}/ca.pem", "-days", "2", "-subj", "/CN=Test CA")

    def __call__(self, cfg, method, path, body=None):
        assert cfg["apikey"] == KEY and cfg["raqib"] == "https://raqib.convergent.tn"
        if path == "/api/v1/enrol/name":
            return {"cn": "stargate@simalco" if self.wrong != "bad_name" else "x; rm -rf /"}
        if path == "/api/v1/enrol":
            assert "PRIVATE" not in json.dumps(body)                       # only the request leaves
            self.csr = body["csr"]
            pub = subprocess.run([OPENSSL, "req", "-pubkey", "-noout"], input=self.csr.encode(), check=True,
                                 capture_output=True).stdout
            fp = self.k.pubkey_fingerprint(pub)
            return {"id": "ab" * 10, "status": "pending", "fingerprint": fp if self.wrong != "fp" else "00" * 8}
        assert path.startswith("/api/v1/enrol/" + "ab" * 10 + "?external_id=opnsense-")
        if self.status != "signed":
            return {"status": self.status}
        csr = self.csr
        if self.wrong == "other_key":                                     # a certificate for somebody else's key
            csr = subprocess.run([OPENSSL, "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                                  "-nodes", "-keyout", f"{self.d}/other.key", "-subj", "/CN=stargate@simalco"],
                                 check=True, capture_output=True).stdout.decode()
        with open(f"{self.d}/req.csr", "w") as fh:
            fh.write(csr)
        subj = ["-subj", "/CN=stargate@acme"] if self.wrong == "other_name" else []
        args = ["x509", "-req", "-in", f"{self.d}/req.csr", "-CA", f"{self.d}/ca.pem", "-CAkey", f"{self.d}/ca.key",
                "-days", "1", "-out", f"{self.d}/cert.pem"]
        if subj:
            args = ["x509", "-req", "-in", f"{self.d}/req.csr", "-CA", f"{self.d}/ca.pem", "-CAkey", f"{self.d}/ca.key",
                    "-days", "1", "-out", f"{self.d}/cert.pem", *subj]
        subprocess.run([OPENSSL, *args], check=True, capture_output=True)
        with open(f"{self.d}/cert.pem") as a, open(f"{self.d}/ca.pem") as b:
            return {"status": "signed", "certificate": a.read() + b.read()}


@unittest.skipUnless(OPENSSL, "openssl not installed")
class Enrol(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.k = load(self.d)

    def test_request_then_collect(self):
        fake = FakeRaqib(self.d, self.k)
        self.k._raqib = fake
        r = self.k.enrol()
        self.assertEqual((r["status"], r["cn"]), ("pending", "stargate@simalco"))
        key = os.path.join(self.k.RAQIB_DIR, "raqib.key")
        self.assertEqual(oct(os.stat(key).st_mode & 0o777), "0o600")
        self.assertEqual(oct(os.stat(self.k.RAQIB_DIR).st_mode & 0o777), "0o700")
        subject = subprocess.run([OPENSSL, "req", "-noout", "-subject", "-nameopt", "RFC2253"], input=fake.csr.encode(),
                                 capture_output=True).stdout.decode()
        self.assertEqual(subject.strip(), "subject=O=Raqib,CN=stargate@simalco")
        self.assertEqual(self.k.enrolstatus(install=False)["status"], "pending")
        fake.status = "signed"
        out = self.k.enrolstatus(install=False)
        self.assertEqual(out["status"], "signed")
        self.assertTrue(os.path.exists(os.path.join(self.k.RAQIB_DIR, "raqib.pem")))
        self.assertEqual(self.k.enrolforget()["status"], "none")
        self.assertFalse(os.path.exists(key))

    def _configured(self, subj, enabled="1", transport="tls4"):
        """A config.xml with a TLS syslog destination using a certificate of this subject (0.13.3)."""
        import base64
        subprocess.run([OPENSSL, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                        "-keyout", f"{self.d}/old.key", "-out", f"{self.d}/old.pem", "-days", "3", "-subj", subj],
                       check=True, capture_output=True)
        crt = base64.b64encode(open(f"{self.d}/old.pem", "rb").read()).decode()
        with open(self.k.CONFIG, "w", encoding="utf-8") as fh:
            fh.write(f"<opnsense><system><hostname>stargate</hostname></system><cert><refid>c1</refid><crt>{crt}</crt>"
                     f"</cert><OPNsense><kashef><apikey>{KEY}</apikey></kashef><Syslog><destinations><destination>"
                     f"<enabled>{enabled}</enabled><transport>{transport}</transport><hostname>raqib-collect.example"
                     f"</hostname><certificate>c1</certificate></destination></destinations></Syslog></OPNsense>"
                     f"</opnsense>")

    def test_already_enrolled_detected(self):
        self._configured("/O=Raqib/CN=stargate@acoustica")
        self.k._raqib = lambda *a, **kw: self.fail("Raqib must not be asked")
        out = self.k.enrolstatus()
        self.assertEqual((out["status"], out["cn"]), ("enrolled", "stargate@acoustica"))
        self.assertTrue(out["until"])
        with self.assertRaisesRegex(ValueError, "already sends its logs to Raqib as stargate@acoustica"):
            self.k.enrol()
        self.assertFalse(os.path.exists(os.path.join(self.k.RAQIB_DIR, "raqib.key")))

    def test_not_enrolled_when_not_raqib(self):
        for subj, enabled, transport in (("/O=Other/CN=fw@acme", "1", "tls4"), ("/O=Raqib/CN=fw@acme", "0", "tls4"),
                                         ("/O=Raqib/CN=fw@acme", "1", "udp4"), ("/O=Raqib/CN=no-client", "1", "tls4")):
            self._configured(subj, enabled, transport)
            self.assertEqual(self.k.enrolstatus()["status"], "none", subj + enabled + transport)

    def test_certificate_for_another_key_refused(self):
        for wrong in ("other_key", "other_name"):
            k = load(tempfile.mkdtemp())
            fake = FakeRaqib(self.d, k, wrong)
            k._raqib = fake
            k.enrol()
            fake.status = "signed"
            with self.assertRaises(ValueError):
                k.enrolstatus(install=False)
            self.assertFalse(os.path.exists(os.path.join(k.RAQIB_DIR, "raqib.pem")), wrong)

    def test_bad_answers_refused(self):
        self.k._raqib = FakeRaqib(self.d, self.k, "bad_name")
        with self.assertRaises(ValueError):
            self.k.enrol()
        self.k._raqib = FakeRaqib(self.d, self.k, "fp")
        with self.assertRaises(ValueError):
            self.k.enrol()                                  # the server did not record this key: nothing kept
        self.assertFalse(os.path.exists(os.path.join(self.k.RAQIB_DIR, "raqib.key")))
        self.assertEqual(self.k.enrolstatus(install=False), {"status": "none"})

    def test_https_only(self):
        cfg = dict(self.k.settings(), raqib="http://raqib.example")
        with self.assertRaises(ValueError):
            self.k._raqib(cfg, "GET", "/x")


if __name__ == "__main__":
    unittest.main()
