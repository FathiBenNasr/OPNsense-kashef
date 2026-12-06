"""Several reports on the firewall: one PDF per analysis, listed newest first, each deleted on its own (owner's report
of 3 December 2026: a second report overwrote the first and the delete button did not say which one it deleted)."""
import importlib.util
import json
import os
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(os.path.dirname(HERE), "security", "kashef", "src", "opnsense", "scripts", "OPNsense", "Kashef", "kashef.py")
A1, A2 = "an_" + "1" * 24, "an_" + "2" * 24


def plugin():
    spec = importlib.util.spec_from_file_location("kashef_plugin_reports", SCRIPT)
    k = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(k)
    d = tempfile.mkdtemp()
    k.STATE_DIR = d
    k.STATE, k.PENDING = os.path.join(d, "state.json"), os.path.join(d, "pending.xml")
    k.keep = False
    k.settings = lambda path=None: {"server": "https://kashef.example", "apikey": "rs_" + "x" * 40, "language": "en",
                                    "keep_summary": k.keep}
    k.calls = []

    def fake(cfg, method, path, body=None, headers=None, raw=False):
        k.calls.append((method, path))
        if raw:
            return b"%PDF-1.7 " + path.encode()
        if method == "GET":
            aid = path.rsplit("/", 1)[1]
            return {"status": "done", "score": {"overall": 70, "grade": "C"},
                    "files": [{"kind": "pdf", "url": f"/api/v1/analyses/{aid}/files/r.pdf"}]}
        return {}
    k._request = fake
    return k


class Reports(unittest.TestCase):
    def test_each_analysis_its_own_pdf_and_delete(self):
        k = plugin()
        k._save([{"id": A2, "sent": 2, "status": "queued"}, {"id": A1, "sent": 1, "status": "queued"}])
        st = k.status()
        self.assertEqual([A2, A1], [a["id"] for a in st["analyses"]])
        self.assertTrue(all(a["report"] and a["status"] == "done" for a in st["analyses"]))
        with open(k.report_path(A1), "rb") as fh:
            self.assertIn(A1.encode(), fh.read())                      # each file holds its own report
        k.delete(A1)
        self.assertIn(("DELETE", f"/api/v1/analyses/{A1}?forget=1"), k.calls)   # option off: nothing kept
        self.assertNotIn(("DELETE", f"/api/v1/analyses/{A2}"), k.calls)
        self.assertEqual([A2], [a["id"] for a in k.status()["analyses"]])
        self.assertTrue(os.path.exists(k.report_path(A2)))

    def test_several_deleted_at_once(self):
        k = plugin()
        a3 = "an_" + "3" * 24
        k._save([{"id": i, "sent": 1, "status": "done"} for i in (A1, A2, a3)])
        with self.assertRaises(ValueError):
            k.delete_many(A1 + ",an_" + "9" * 24)                      # one unknown: none deleted
        for bad in ("", ",", A1 + ",../state", A1 + ","):
            with self.assertRaises(ValueError):
                k.delete_many(bad)
        self.assertEqual(3, len(k._analyses()))
        real = k._request

        def down(cfg, method, path, *a, **kw):
            if A2 in path:
                raise OSError("server down")
            return real(cfg, method, path, *a, **kw)
        k._request = down
        out = k.delete_many(",".join((A1, A2, a3, A1)))
        self.assertEqual(([A1, a3], [A2], "partial"), (out["deleted"], out["failed"], out["status"]))
        self.assertEqual([A2], [a["id"] for a in k._analyses()])       # still listed: can be tried again

    def test_finished_reports_not_fetched_again(self):
        k = plugin()
        k._save([{"id": A1, "sent": 1, "status": "queued"}])
        k.status()
        n = len(k.calls)
        k.status()
        self.assertEqual(n, len(k.calls))

    def test_ids_validated(self):
        k = plugin()
        for bad in ("../state", "an_123", "an_" + "g" * 24, ""):
            with self.assertRaises(ValueError):
                k.report_path(bad)
            with self.assertRaises(ValueError):
                k.delete(bad)
        with self.assertRaises(ValueError):
            k.delete(A1)                                               # not one of ours

    def test_old_single_state_migrated(self):
        k = plugin()
        with open(k.STATE, "w") as fh:
            json.dump({"id": A1, "sent": 1, "status": "done", "score": 50}, fh)
        with open(os.path.join(k.STATE_DIR, "report.pdf"), "wb") as fh:
            fh.write(b"%PDF-old")
        st = k.status()
        self.assertEqual([A1], [a["id"] for a in st["analyses"]])
        self.assertTrue(st["analyses"][0]["report"])
        self.assertFalse(os.path.exists(os.path.join(k.STATE_DIR, "report.pdf")))

    def test_send_refused_past_the_limit(self):
        k = plugin()
        k._save([{"id": "an_%024x" % i, "status": "done"} for i in range(k.MAX_KEPT)])
        with self.assertRaises(ValueError):
            k.send("0" * 64)

    def test_kept_summary_follows_the_option(self):
        k = plugin()
        k.keep = True
        k._save([{"id": A1, "sent": 1, "status": "done"}])
        k.delete(A1)
        self.assertIn(("DELETE", f"/api/v1/analyses/{A1}"), k.calls)               # option on: score and findings stay

    def test_option_sent_with_the_copy(self):
        k = plugin()
        sent = []
        k._request = lambda cfg, method, path, body=None, headers=None, raw=False: sent.append(body) or {"id": A1}
        with open(k.PENDING, "wb") as fh:
            fh.write(b"<opnsense/>")
        import hashlib
        sha = hashlib.sha256(b"<opnsense/>").hexdigest()
        k.send(sha)
        self.assertIn(b'name="keep_summary"\r\n\r\n0\r\n', sent[0])
        k.keep = True
        with open(k.PENDING, "wb") as fh:
            fh.write(b"<opnsense/>")
        k._request = lambda cfg, method, path, body=None, headers=None, raw=False: sent.append(body) or {"id": A2}
        k.send(sha)
        self.assertIn(b'name="keep_summary"\r\n\r\n1\r\n', sent[1])


if __name__ == "__main__":
    unittest.main()
