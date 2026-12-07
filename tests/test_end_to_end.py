"""End to end against a real Kashef server run locally over TLS (self-signed certificate trusted through SSL_CERT_FILE).
Skipped unless KASHEF_SRC points to a Kashef source tree (its app/ directory) and Flask is installed."""
import importlib.util
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest

SRC = os.environ.get("KASHEF_SRC")
HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(os.path.dirname(HERE), "security", "kashef", "src", "opnsense", "scripts", "OPNsense", "Kashef", "kashef.py")


@unittest.skipUnless(SRC and os.path.isdir(os.path.join(SRC or "", "app")), "KASHEF_SRC not set")
class EndToEnd(unittest.TestCase):
    def test_two_reports_listed_and_deleted_one_by_one(self):
        d = tempfile.mkdtemp()
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", f"{d}/key.pem", "-out",
                        f"{d}/cert.pem", "-days", "1", "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost"],
                       check=True, capture_output=True)
        os.environ.update(KASHEF_DATA=f"{d}/data", KASHEF_STIG_FETCH="0", SSL_CERT_FILE=f"{d}/cert.pem")
        sys.path.insert(0, os.path.join(SRC, "app"))
        import store
        import web
        from werkzeug.serving import make_server
        store.init()
        _, key, _ = store.create_token("community test", "community:kr_test", scopes="community")
        srv = make_server("localhost", 0, web.app, threaded=True, ssl_context=(f"{d}/cert.pem", f"{d}/key.pem"))
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        spec = importlib.util.spec_from_file_location("kashef_plugin_e2e", SCRIPT)
        k = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(k)
        k.STATE_DIR = f"{d}/state"
        k.PENDING, k.STATE = (os.path.join(k.STATE_DIR, n) for n in ("pending.xml", "state.json"))
        with open(os.path.join(SRC, "tests", "fixtures", "opn_small.xml"), encoding="utf-8") as fh:
            conf = fh.read().replace("</opnsense>", f"<OPNsense><kashef><server>https://localhost:{srv.server_port}</server>"
                                                    f"<apikey>{key}</apikey><language>fr</language><identity>1</identity>"
                                                    "</kashef></OPNsense></opnsense>")
        k.CONFIG = f"{d}/config.xml"
        with open(k.CONFIG, "w", encoding="utf-8") as fh:
            fh.write(conf)
        try:
            p = k.prepare()
            self.assertNotIn(key, p["preview"])                       # the plugin's own key never leaves
            with self.assertRaises(ValueError):
                k.send("0" * 64)
            first = k.send(p["sha256"])
            self.assertFalse(os.path.exists(k.PENDING))
            second = k.send(k.prepare()["sha256"])                   # a second report, the first one kept
            self.assertNotEqual(first["id"], second["id"])
            for _ in range(120):
                st = k.status()
                if all(a["status"] in ("done", "failed") for a in st["analyses"]):
                    break
                time.sleep(1)
            self.assertEqual([second["id"], first["id"]], [a["id"] for a in st["analyses"]])   # newest first
            self.assertEqual(["done", "done"], [a["status"] for a in st["analyses"]], st)
            pdf = all(a["report"] for a in st["analyses"])          # False where the server cannot print PDFs
            print("PDF fetched" if pdf else "PDF not checked: this server cannot print PDFs", file=sys.stderr)
            for a in (first, second) if pdf else ():
                self.assertGreater(os.path.getsize(k.report_path(a["id"])), 1000)
            k.delete(first["id"])                                    # only that one goes
            self.assertEqual([second["id"]], [a["id"] for a in k.status()["analyses"]])
            self.assertFalse(os.path.exists(k.report_path(first["id"])))
            self.assertEqual(pdf, os.path.exists(k.report_path(second["id"])))
            k.delete(second["id"])
            self.assertEqual({"state.json"}, set(os.listdir(k.STATE_DIR)) - {"device_id"})   # kept without a host UUID
            self.assertEqual([], k.status()["analyses"])
        finally:
            srv.shutdown()


if __name__ == "__main__":
    unittest.main()
