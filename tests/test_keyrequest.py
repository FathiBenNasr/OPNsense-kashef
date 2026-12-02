"""Key requested from the firewall against a real Kashef server (local, TLS): e-mail verified by its link, approved by
the administrator, collected by the plugin with its poll secret; the key is never mailed and never shown in a page.
Skipped unless KASHEF_SRC points to a Kashef source tree and Flask is installed."""
import base64
import importlib.util
import os
import re
import subprocess
import sys
import tempfile
import threading
import unittest

SRC = os.environ.get("KASHEF_SRC")
HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(os.path.dirname(HERE), "security", "kashef", "src", "opnsense", "scripts", "OPNsense", "Kashef", "kashef.py")


def b64(s):
    return base64.urlsafe_b64encode(s.encode()).decode().rstrip("=")


@unittest.skipUnless(SRC and os.path.isdir(os.path.join(SRC or "", "app")), "KASHEF_SRC not set")
class KeyRequest(unittest.TestCase):
    def test_request_verify_approve_collect(self):
        d = tempfile.mkdtemp()
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", f"{d}/key.pem", "-out",
                        f"{d}/cert.pem", "-days", "1", "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost"],
                       check=True, capture_output=True)
        os.environ.update(KASHEF_DATA=f"{d}/data", KASHEF_STIG_FETCH="0", SSL_CERT_FILE=f"{d}/cert.pem",
                          KASHEF_COMMUNITY_KEYS="1", KASHEF_SMTP_HOST="smtp.invalid")
        sys.path.insert(0, os.path.join(SRC, "app"))
        import mailer
        import store
        import web
        from werkzeug.serving import make_server
        store.init()
        sent = []
        mailer.send = lambda to, subject, text, reply_to=None: sent.append((to, text))
        srv = make_server("localhost", 0, web.app, threaded=True, ssl_context=(f"{d}/cert.pem", f"{d}/key.pem"))
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        spec = importlib.util.spec_from_file_location("kashef_plugin_key", SCRIPT)
        k = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(k)
        k.STATE_DIR = f"{d}/state"
        k.KEYREQ, k.KEYPENDING = (os.path.join(k.STATE_DIR, n) for n in ("keyreq.json", "apikey.pending"))
        k.CONFIG = f"{d}/config.xml"
        with open(k.CONFIG, "w", encoding="utf-8") as fh:
            fh.write(f"<opnsense><system><hostname>fw-test</hostname><user><name>root</name><scope>system</scope>"
                     f"<email>admin@example.org</email></user></system><OPNsense><kashef>"
                     f"<server>https://localhost:{srv.server_port}</server><language>de</language></kashef></OPNsense>"
                     f"</opnsense>")
        try:
            info = k.info()
            self.assertEqual((info["email"], info["hostname"], info["has_key"]), ("admin@example.org", "fw-test", False))
            r = k.keyrequest(b64(info["email"]), b64("Admin"), b64("Lab"))
            self.assertEqual(r["status"], "unverified")
            self.assertEqual(oct(os.stat(k.KEYREQ).st_mode & 0o777), "0o600")
            with open(k.KEYREQ, encoding="utf-8") as fh:
                poll = __import__("json").load(fh)["poll_key"]
            to, text = sent[-1]
            self.assertEqual(to, "admin@example.org")
            self.assertNotIn(poll, text)                                 # the poll secret is never mailed
            self.assertEqual(k.keystatus()["status"], "unverified")
            code = re.search(r"/api-key/verify/([A-Za-z0-9_-]{20,64})", text).group(1)
            page = web.app.test_client().post(f"/api-key/verify/{code}").data.decode()
            self.assertNotIn("/api-key/claim/", page)
            self.assertEqual(k.keystatus()["status"], "pending")
            store.decide_key_request(r["id"], "approved", "admin")
            got = k.keystatus()
            self.assertEqual(got["status"], "issued")
            self.assertTrue(store.check_token(got["key"]))
            self.assertEqual(k.keystatus()["key"], got["key"])           # kept until the GUI saved it
            k.keydone()
            self.assertEqual(k.keystatus()["status"], "none")
            with self.assertRaises(ValueError):
                k.keyrequest(b64("not-an-address"), b64("Admin"), b64(""))
        finally:
            srv.shutdown()


if __name__ == "__main__":
    unittest.main()
