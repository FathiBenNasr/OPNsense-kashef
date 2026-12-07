"""Watch-on-change (0.7.0): a changed configuration is sent without asking again, its score compared with the kept
configuration's; a lower score raises an alert with what changed (secrets hidden), until the administrator keeps the
change or goes back. Unchanged configuration, or the option off: nothing leaves the firewall."""
import importlib.util
import os
import tempfile
import unittest
import urllib.error

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(os.path.dirname(HERE), "security", "kashef", "src", "opnsense", "scripts", "OPNsense", "Kashef",
                      "kashef.py")

CONF = """<?xml version="1.0"?>
<opnsense><revision><time>{rev}</time></revision><system><hostname>fw</hostname>
<user><name>root</name><password>$2y$10$secrethash</password></user></system>
<filter><rule uuid="1111aaaa-0000-0000-0000-000000000001"><type>pass</type><destination><port>{port}</port></destination></rule>
</filter></opnsense>
"""


def plugin(watch=True, notify=True):
    spec = importlib.util.spec_from_file_location("kashef_plugin_watch", SCRIPT)
    k = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(k)
    d = tempfile.mkdtemp()
    k.STATE_DIR = d
    k.STATE, k.PENDING = os.path.join(d, "state.json"), os.path.join(d, "pending.xml")
    k.WATCH, k.BASELINE, k.LOCK = os.path.join(d, "watch.json"), os.path.join(d, "baseline.xml"), os.path.join(d, "l")
    k.RULES_DEBUG = os.path.join(d, "none")
    k.CONFIG = os.path.join(d, "config.xml")
    k.HOSTID = os.path.join(d, "hostid")
    k.opts = {"watch": watch, "notify": notify}
    k.settings = lambda path=None: {"server": "https://kashef.example", "apikey": "rs_" + "x" * 40, "language": "fr",
                                    "identity": True, "descriptions": False, "keep_summary": False, **k.opts}
    k.calls, k.scores, k.n, k.engine, k.refuse = [], [], [0], "1.0.0", set()

    def fake(cfg, method, path, body=None, headers=None, raw=False):
        k.calls.append((method, path, body))
        if method == "POST":
            k.n[0] += 1
            if k.n[0] in k.refuse:
                raise urllib.error.HTTPError(path, 429, "quota", {}, None)
            return {"id": "an_%024x" % k.n[0], "status": "queued"}
        if raw:
            return b"%PDF-1.7"
        if method == "GET":
            i = int(path.rsplit("_", 1)[1], 16)
            return {"status": "done", "score": {"overall": k.scores[i - 1], "grade": "C"}, "notify": "sent",
                    "rulescope_version": k.engine,
                    "files": [{"kind": "pdf", "url": f"/api/v1/analyses/{path.rsplit('/', 1)[1]}/files/r.pdf"}]}
        return {}
    k._request = fake
    return k


def write(k, port, rev=1, age=1000):
    with open(k.CONFIG, "w") as fh:
        fh.write(CONF.format(port=port, rev=rev))
    t = os.path.getmtime(k.CONFIG) - age
    os.utime(k.CONFIG, (t, t))


def run(k):
    return k.watch(sleep=lambda s: None)


class Watch(unittest.TestCase):
    def test_off_sends_nothing(self):
        k = plugin(watch=False)
        write(k, 22)
        self.assertEqual("off", run(k)["status"])
        self.assertEqual([], k.calls)

    def test_drop_raises_alert_then_keep(self):
        k = plugin()
        k.scores = [80, 70]
        write(k, 443)
        r = run(k)
        self.assertEqual(("analysed", False), (r["status"], r["alert"]))
        post = [c for c in k.calls if c[0] == "POST"][0][2]
        self.assertIn(b'name="notify"\r\n\r\n1', post)                     # the server e-mails the report
        self.assertNotIn(b"secrethash", post)                              # same sanitised copy as by hand
        write(k, 443, rev=2)                                               # saved again, nothing changed
        self.assertEqual("unchanged", run(k)["status"])
        self.assertEqual(1, len([c for c in k.calls if c[0] == "POST"]))
        write(k, 22, rev=3)
        r = run(k)
        self.assertEqual((80, 70, True), (r["before"], r["after"], r["alert"]))
        st = k.watchstate()
        self.assertEqual(70, st["alert"]["after"])
        ch = st["changes"]
        self.assertEqual(1, len(ch))
        self.assertEqual(("filter/rule[1111aaaa]/destination/port", "443", "22"),
                         (ch[0]["path"], ch[0]["before"], ch[0]["after"]))
        self.assertNotIn("secrethash", str(st))
        with open(k.BASELINE) as fh:                                       # the reference stays the good one
            self.assertIn("<port>443</port>", fh.read())
        k.keep()
        self.assertNotIn("alert", k.watchstate())
        with open(k.BASELINE) as fh:
            self.assertIn("<port>22</port>", fh.read())

    def test_back_to_reference_clears_alert(self):
        k = plugin()
        k.scores = [80, 70, 80]
        write(k, 443)
        run(k)
        write(k, 22, rev=2)
        self.assertTrue(run(k)["alert"])
        write(k, 443, rev=3)                                               # the administrator undid it by hand
        self.assertFalse(run(k)["alert"])
        self.assertNotIn("alert", k.watchstate())

    def test_still_lower_than_reference_after_another_change(self):
        k = plugin()
        k.scores = [80, 60, 75]
        write(k, 443)
        run(k)
        write(k, 22, rev=2)
        run(k)
        write(k, 23, rev=3)                                                # better than 60, still under 80
        r = run(k)
        self.assertEqual((80, 75, True), (r["before"], r["after"], r["alert"]))

    def test_server_update_alone_raises_no_alert(self):
        """stargate, 7 December 2026: three new checks on the server took 2 points; only the language had changed."""
        k = plugin()
        k.scores = [58, 56, 56]                                            # the third: the kept configuration again
        write(k, 443)
        run(k)
        k.engine = "1.1.0"
        write(k, 8443, rev=2)
        r = run(k)
        self.assertEqual((56, 56, False), (r["before"], r["after"], r["alert"]))
        posts = [c[2] for c in k.calls if c[0] == "POST"]
        self.assertEqual(3, len(posts))
        self.assertIn(b"<port>443</port>", posts[2])                       # the kept configuration, sanitised too
        self.assertNotIn(b"secrethash", posts[2])
        self.assertIn(b'name="notify"\r\n\r\n0', posts[2])                # no e-mail for it
        self.assertIn(("DELETE", "/api/v1/analyses/an_%024x?forget=1" % 3, None), k.calls)
        self.assertEqual(["an_%024x" % 2, "an_%024x" % 1], [a["id"] for a in k._analyses()])

    def test_server_update_and_real_drop(self):
        k = plugin()
        k.scores = [58, 50, 56]
        write(k, 443)
        run(k)
        k.engine = "1.1.0"
        write(k, 22, rev=2)
        r = run(k)
        self.assertEqual((56, 50, True), (r["before"], r["after"], r["alert"]))

    def test_server_update_does_not_hide_a_drop(self):
        k = plugin()
        k.scores = [58, 60, 70]                                            # the new server is kinder: 58 became 70
        write(k, 443)
        run(k)
        k.engine = "1.1.0"
        write(k, 22, rev=2)
        r = run(k)
        self.assertEqual((70, 60, True), (r["before"], r["after"], r["alert"]))

    def test_reference_not_analysed_again_for_nothing(self):
        k = plugin()
        k.scores = [80, 70, 65]
        for rev, port in enumerate((443, 22, 23), 1):                      # same server, same day: one analysis each
            write(k, port, rev=rev)
            run(k)
        self.assertEqual(3, k.n[0])

    def test_drop_on_another_day_checks_the_reference(self):
        k = plugin()
        k.scores = [80, 78, 78]                                            # a CVE published since
        write(k, 443)
        run(k)
        w = k._watch_state()
        w["baseline_day"] = "2026-01-01"
        k._write(k.WATCH, __import__("json").dumps(w))
        write(k, 8443, rev=2)
        self.assertFalse(run(k)["alert"])

    def test_reference_refused_by_the_server_keeps_the_alert(self):
        k = plugin()
        k.scores, k.refuse = [58, 56], {3}                                 # daily quota reached
        write(k, 443)
        run(k)
        k.engine = "1.1.0"
        write(k, 22, rev=2)
        r = run(k)
        self.assertEqual((58, 56, True), (r["before"], r["after"], r["alert"]))
        self.assertFalse(os.path.exists(k.PENDING))

    def test_state_of_0_8_1_has_no_server_version(self):
        k = plugin()
        k.scores = [58, 56, 56]
        write(k, 443)
        run(k)
        w = k._watch_state()
        for f in ("baseline_engine", "baseline_day"):
            del w[f]
        k._write(k.WATCH, __import__("json").dumps(w))
        write(k, 8443, rev=2)
        self.assertFalse(run(k)["alert"])

    def test_waits_while_the_administrator_saves(self):
        k = plugin()
        k.scores = [80]
        write(k, 443, age=0)
        self.assertEqual("settling", run(k)["status"])
        self.assertEqual([], k.calls)

    def test_rule_added_is_one_line(self):
        k = plugin()
        old = CONF.format(port=443, rev=1).encode()
        new = old.replace(b"</filter>", b'<rule uuid="2222bbbb-0000-0000-0000-000000000002"><type>pass</type>'
                                        b"<descr>open RDP</descr><gateway></gateway></rule></filter>")
        ch, n = k.changes(old, new)
        self.assertEqual(1, n)
        self.assertEqual("filter/rule[2222bbbb]", ch[0]["path"])
        self.assertIsNone(ch[0]["before"])
        self.assertTrue(ch[0]["after"].startswith("descr=open RDP; type=pass"))
        self.assertNotIn("gateway", ch[0]["after"])                       # empty fields left out
        ch, n = k.changes(new, old)
        self.assertEqual((1, None), (n, ch[0]["after"]))

    def test_changed_secret_never_shown(self):
        k = plugin()
        old = CONF.format(port=443, rev=1).encode()
        new = old.replace(b"secrethash", b"otherhash")
        ch, n = k.changes(old, new)
        self.assertNotIn("hash", str(ch))

    def test_kept_score_is_the_new_reference(self):
        k = plugin()
        k.scores = [80, 70, 72]
        write(k, 443)
        run(k)
        write(k, 22, rev=2)
        run(k)
        k.keep()
        write(k, 23, rev=3)                                                # 72: above the kept 70
        self.assertFalse(run(k)["alert"])

    def test_reverted_clears_the_alert(self):
        k = plugin()
        k.scores = [80, 70]
        write(k, 443)
        run(k)
        write(k, 22, rev=2)
        run(k)
        k.reverted()
        self.assertNotIn("alert", k.watchstate())

    def test_makes_room_with_its_own_oldest_analysis(self):
        k = plugin()
        k._save([{"id": "an_%024x" % (900 + i), "sent": i, "status": "done", "auto": i == 1, "score": 80}
                 for i in range(k.MAX_KEPT)][::-1])
        k.scores = [0] * 1000
        k.scores[0] = 80
        write(k, 443)
        run(k)
        self.assertIn(("DELETE", "/api/v1/analyses/an_%024x?forget=1" % 901, None), k.calls)   # its own, not 900
        self.assertEqual(k.MAX_KEPT, len(k._analyses()))

    def test_manual_send_never_auto(self):
        k = plugin()
        write(k, 443)
        s = k.prepare()
        k.send(s["sha256"])
        body = [c for c in k.calls if c[0] == "POST"][0][2]
        self.assertNotIn(b'name="notify"', body)
        self.assertNotIn("auto", k._analyses()[0])


if __name__ == "__main__":
    unittest.main()
