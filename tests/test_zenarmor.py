"""Zenarmor (0.9.0): where it is installed and the option is on, its policies are joined to the copy. Its database also
holds passwords, API keys and users: only the listed columns can leave, in a new database, all of it shown before."""
import io
import os
import sqlite3
import sys
import tarfile
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_watch import plugin, run, write  # noqa: E402

# column names and types of a Zenarmor 2.7 settings.db (tables not read by the plugin: those that hold secrets)
SCHEMA = """
CREATE TABLE sensei_version(id INTEGER PRIMARY KEY AUTOINCREMENT, version text, creation_date NUMERIC);
CREATE TABLE policies (id INTEGER PRIMARY KEY, uuid text, name TEXT, usernames TEXT, groups TEXT, interfaces TEXT, vlans TEXT,
  networks TEXT, macaddresses TEXT, devices TEXT, directions TEXT, delete_status INTEGER default 0, status INTEGER default 1,
  webcategory_type TEXT, sort_number integer default 0, cloud_id text, tls_enabled INTEGER default 0, block_ech INTEGER);
CREATE TABLE web_categories (id INTEGER PRIMARY KEY, name TEXT UNIQUE, is_security_category INTEGER, is_advanced INTEGER);
CREATE TABLE policy_web_categories (id INTEGER PRIMARY KEY, policy_id TEXT, web_categories_id INTEGER, uuid TEXT, action TEXT);
CREATE TABLE application_categories (id INTEGER PRIMARY KEY, name TEXT, uuid TEXT);
CREATE TABLE applications (id INTEGER PRIMARY KEY, name TEXT, description TEXT, web_20_category_id INTEGER,
  application_category_id INTEGER);
CREATE TABLE policy_app_categories (id INTEGER PRIMARY KEY, policy_id TEXT, application_id INTEGER, uuid TEXT, action TEXT);
CREATE TABLE custom_web_categories (id INTEGER PRIMARY KEY, name TEXT, uuid TEXT, action TEXT);
CREATE TABLE policy_custom_web_categories (id INTEGER PRIMARY KEY, policy_id TEXT, custom_web_categories_id INTEGER);
CREATE TABLE custom_web_category_sites (id INTEGER PRIMARY KEY, custom_web_categories_id INTEGER, site TEXT, uuid TEXT, desc TEXT);
CREATE TABLE global_sites (id INTEGER PRIMARY KEY, site TEXT, uuid TEXT, action TEXT, status int default 1, desc TEXT);
CREATE TABLE policy_url_blocks (id INTEGER PRIMARY KEY, policy_id INTEGER NOT NULL, host TEXT, path TEXT, raw TEXT,
  status INTEGER DEFAULT 1);
CREATE TABLE interface_settings (id INTEGER PRIMARY KEY, mode TEXT, lan_interface text, lan_desc text, wan_interface text,
  wan_desc text, tags TEXT);
CREATE TABLE scheduled_report (id INTEGER, enabled INTEGER, mail_server_connection_security TEXT, mail_server_user_name TEXT,
  mail_server_password TEXT, mail_from TEXT);
CREATE TABLE restapi_keys (id INTEGER PRIMARY KEY, user TEXT, apikey TEXT);
CREATE TABLE users_cache (policyid INTEGER, username TEXT, ip_address TEXT);
INSERT INTO sensei_version (version) VALUES ('2.7.4');
INSERT INTO policies (id, uuid, name, sort_number, webcategory_type, cloud_id) VALUES (0, '0', 'Default', 9, 'permissive', 'CLOUDID');
INSERT INTO policies (id, uuid, name, usernames, groups, macaddresses, networks, devices, sort_number) VALUES
  (3, 'u3', 'Accounting floor', 'alice,bob', 'staff-finance', '00:11:22:33:44:55', '10.1.0.0/24', 'DEVICEID', 1);
INSERT INTO policies (id, uuid, name, delete_status) VALUES (5, 'u5', 'Removed policy', 1);
INSERT INTO web_categories VALUES (1, 'Phishing', 1, 0), (2, 'News', 0, 0);
INSERT INTO policy_web_categories (policy_id, web_categories_id, action) VALUES ('0', 1, 'accept'), ('3', 1, 'reject'),
  ('5', 1, 'accept');
INSERT INTO application_categories VALUES (1, 'Proxy', 'x');
INSERT INTO applications VALUES (7, 'Tor', 'APPDESCRIPTION', 1, 1);
INSERT INTO policy_app_categories (policy_id, application_id, action) VALUES ('0', 7, 'reject');
INSERT INTO custom_web_categories VALUES (1, 'Partners list', 'x', 'accept'), (2, 'Unused list', 'x', 'accept');
INSERT INTO policy_custom_web_categories (policy_id, custom_web_categories_id) VALUES ('3', 1);
INSERT INTO custom_web_category_sites (custom_web_categories_id, site, desc) VALUES (1, 'intranet.acme.example', 'SITENOTE'),
  (1, 'partner.example', ''), (2, 'unused.example', '');
INSERT INTO global_sites (site, action, status, desc) VALUES ('notacme.example', 'accept', 1, 'SITENOTE');
INSERT INTO policy_url_blocks (policy_id, host, path, raw) VALUES (3, 'files.example', '/get?token=URLTOKEN', 'URLTOKEN');
INSERT INTO interface_settings (mode, lan_interface, lan_desc) VALUES ('routedG', 'em1', 'LAN floor 2');
INSERT INTO scheduled_report VALUES (1, 1, 'false', 'MAILUSER', 'MAILPASSWORD', 'MAILFROM');
INSERT INTO restapi_keys (user, apikey) VALUES ('APIUSER', 'APIKEYVALUE');
INSERT INTO users_cache VALUES (0, 'CACHEDUSER', '10.1.0.9');
"""
NEVER = ["MAILUSER", "MAILPASSWORD", "MAILFROM", "APIUSER", "APIKEYVALUE", "CACHEDUSER", "URLTOKEN", "CLOUDID", "DEVICEID",
         "SITENOTE", "APPDESCRIPTION", "Removed policy", "Unused list", "unused.example"]
IDENTITY = ["alice", "bob", "staff-finance", "00:11:22:33:44:55", "acme.example"]
NAMES = ["Accounting floor", "Partners list", "LAN floor 2"]
CONF = """<?xml version="1.0"?><opnsense><system><hostname>fw</hostname><domain>acme.example</domain>
<user><name>bob</name></user></system></opnsense>"""


def bench(option=True, identity=True, descriptions=False, schema=SCHEMA, installed=True):
    k = plugin()
    k.opts.update(zenarmor=option, identity=identity, descriptions=descriptions)
    db = os.path.join(k.STATE_DIR, "zen", "settings.db")
    k.ZEN_DBS = (os.path.join(k.STATE_DIR, "absent.db"), db)
    if installed:
        os.mkdir(os.path.dirname(db))
        c = sqlite3.connect(db)
        c.execute("PRAGMA journal_mode=WAL")
        c.executescript(schema)
        c.commit()
        c.close()
    with open(k.CONFIG, "w", encoding="utf-8") as fh:
        fh.write(CONF)
    return k, db


def pending(k):
    with open(k.PENDING, "rb") as fh:
        return fh.read()


def members(data):
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
        return {m.name: tar.extractfile(m).read() for m in tar}


class Join(unittest.TestCase):
    def test_off_or_absent_sends_the_configuration_only(self):
        for k, _ in (bench(option=False), bench(installed=False)):
            s = k.prepare()
            self.assertNotIn("zenarmor", s)
            self.assertTrue(pending(k).startswith(b"<?xml"))

    def test_detected(self):
        self.assertTrue(bench(option=False)[0].info()["zenarmor"])
        self.assertFalse(bench(installed=False)[0].info()["zenarmor"])

    def test_secrets_never_leave_whatever_the_options(self):
        """Given pseudonyms off, when the copy is prepared, then nothing outside the listed columns is in it."""
        k, _ = bench(identity=False)
        s = k.prepare()
        got = members(pending(k))
        self.assertEqual({"config.xml", "settings.db"}, set(got))
        for x in NEVER:
            self.assertNotIn(x.encode(), got["settings.db"], x)
            self.assertNotIn(x, s["zenarmor"]["preview"], x)
        for x in IDENTITY + NAMES:
            self.assertIn(x.encode(), got["settings.db"], x)        # the administrator chose to keep names

    def test_only_listed_columns(self):
        k, _ = bench()
        k.prepare()
        p = os.path.join(k.STATE_DIR, "out.db")
        with open(p, "wb") as fh:
            fh.write(members(pending(k))["settings.db"])
        c = sqlite3.connect(p)
        for (t,) in c.execute("SELECT name FROM sqlite_master").fetchall():
            cols = {r[1] for r in c.execute(f"PRAGMA table_info({t})")}
            self.assertLessEqual(cols, set(k.ZEN_TABLES[t]), t)
        # a text policy number still finds an INTEGER column, as in Zenarmor's own database
        self.assertEqual([("files.example", "/get")],
                         c.execute("SELECT host, path FROM policy_url_blocks WHERE policy_id = ?", ("3",)).fetchall())
        self.assertEqual([("accept",)], c.execute("SELECT action FROM policy_web_categories WHERE policy_id = ?", ("0",)).fetchall())
        c.close()

    def test_identity_same_pseudonyms_as_the_configuration(self):
        k, _ = bench()
        s = k.prepare()
        got = members(pending(k))
        for x in IDENTITY:
            self.assertNotIn(x.encode(), got["settings.db"].replace(b"notacme.example", b""), x)
        self.assertIn(b"notacme.example", got["settings.db"])       # another domain, only ending alike
        self.assertIn(b"intranet.example.lan", got["settings.db"])
        self.assertIn(b"<name>user1</name>", got["config.xml"])     # bob
        self.assertIn("user2,user1", s["zenarmor"]["preview"])      # alice,bob
        self.assertEqual(1, s["removed"]["zenarmor:usernames"])
        self.assertIn(b"Accounting floor", got["settings.db"])

    def test_descriptions(self):
        k, _ = bench(descriptions=True)
        k.prepare()
        db = members(pending(k))["settings.db"]
        for x in NAMES:
            self.assertNotIn(x.encode(), db, x)
        self.assertIn(b"Default", db)                               # Zenarmor's own name, the same everywhere

    def test_what_is_shown_is_what_is_sent(self):
        k, _ = bench()
        s = k.prepare()
        p = os.path.join(k.STATE_DIR, "out.db")
        data = pending(k)
        with open(p, "wb") as fh:
            fh.write(members(data)["settings.db"])
        self.assertEqual(s["zenarmor"]["preview"], k.zen_text(k.zen_read(p)))
        self.assertEqual(s["preview"].encode(), members(data)["config.xml"])
        with self.assertRaises(ValueError):
            k.send("0" * 64)
        k.send(s["sha256"])
        body = k.calls[-1][2]
        self.assertIn(b'filename="config.tar.gz"', body)
        self.assertIn(data, body)
        self.assertFalse([f for f in os.listdir(k.STATE_DIR) if f.startswith(("pending", "zenarmor"))])

    def test_unsaved_wal_is_read_and_source_untouched(self):
        """Given a change Zenarmor has not yet merged into the main file, then the copy has it."""
        k, db = bench()
        z = sqlite3.connect(db)
        z.execute("INSERT INTO global_sites (site, action) VALUES ('fresh.example', 'accept')")
        z.commit()
        with open(db, "rb") as fh:
            before = fh.read()
        self.assertIn("fresh.example", k.prepare()["zenarmor"]["preview"])
        with open(db, "rb") as fh:
            self.assertEqual(before, fh.read())
        z.close()

    def test_older_database_without_newer_columns(self):
        old = "CREATE TABLE policies (id INTEGER PRIMARY KEY, name TEXT); INSERT INTO policies VALUES (0, 'Default');"
        k, _ = bench(schema=old)
        self.assertEqual(1, k.prepare()["zenarmor"]["policies"])

    def test_unreadable_refuses_rather_than_sending_without(self):
        for content in (b"not a database" * 100, None):
            k, db = bench(schema="CREATE TABLE other (x)")
            if content:
                for f in os.listdir(os.path.dirname(db)):
                    os.remove(os.path.join(os.path.dirname(db), f))
                with open(db, "wb") as fh:
                    fh.write(content)
            with self.assertRaises(ValueError):
                k.prepare()
            self.assertFalse(os.path.exists(k.PENDING))


class WatchWithZenarmor(unittest.TestCase):
    def posts(self, k):
        return len([c for c in k.calls if c[0] == "POST"])

    def start(self, option=True):
        k, db = bench(option=option)
        write(k, 443)
        return k, db

    def edit(self, db):
        c = sqlite3.connect(db)
        c.execute("UPDATE policy_web_categories SET action = 'accept'")
        c.commit()
        c.close()

    def test_unchanged_zenarmor_needs_no_second_analysis(self):
        k, _ = self.start()
        k.scores = [80, 70]
        run(k)
        write(k, 22, rev=2)
        self.assertTrue(run(k)["alert"])
        self.assertEqual(2, self.posts(k))

    def test_zenarmor_change_is_not_blamed_on_the_configuration(self):
        """Given Zenarmor weakened since the reference, when a harmless change is saved, then the reference is scored
        again with the same Zenarmor settings and no alert is raised."""
        k, db = self.start()
        k.scores = [80, 60, 60]
        run(k)
        self.edit(db)
        self.assertEqual("unchanged", run(k)["status"])             # documented: Zenarmor alone starts nothing
        write(k, 8443, rev=2)
        self.assertFalse(run(k)["alert"])
        self.assertEqual(3, self.posts(k))

    def test_turning_the_option_on_raises_no_alert(self):
        k, _ = self.start(option=False)
        k.scores = [80, 60, 60]
        run(k)
        k.opts["zenarmor"] = True
        write(k, 8443, rev=2)
        self.assertFalse(run(k)["alert"])

    def test_real_drop_still_alerts_then_keep(self):
        k, db = self.start()
        k.scores = [80, 50, 60, 50]
        run(k)
        self.edit(db)
        write(k, 22, rev=2)
        r = run(k)
        self.assertEqual((60, 50, True), (r["before"], r["after"], r["alert"]))
        k.keep()
        write(k, 23, rev=3)
        self.assertFalse(run(k)["alert"])
        self.assertEqual(4, self.posts(k))                          # kept with its Zenarmor settings: comparable

    def test_unreadable_zenarmor_is_shown(self):
        k, db = self.start()
        c = sqlite3.connect(db)
        c.execute("DROP TABLE policies")
        c.commit()
        c.close()
        with self.assertRaises(ValueError):
            run(k)
        self.assertIn("Zenarmor", k.watchstate()["error"])


class Server(unittest.TestCase):
    @unittest.skipUnless(os.path.isdir(os.path.join(os.environ.get("KASHEF_SRC") or "/nonexistent", "app")), "KASHEF_SRC not set")
    def test_read_by_kashef(self):
        sys.path.insert(0, os.path.join(os.environ["KASHEF_SRC"], "app"))
        import zenarmor
        k, _ = bench()
        k.prepare()
        config, db = zenarmor.split_input(pending(k))
        self.assertTrue(config.startswith(b"<?xml"))
        p = os.path.join(tempfile.mkdtemp(), "c.xml")
        zenarmor.write_db(p, db)
        z = zenarmor.load(p + zenarmor.DB_SUFFIX)
        self.assertEqual(("2.7.4", ["3", "0"]), (z.version, [x.id for x in z.policies]))
        self.assertEqual({"Phishing": "accept"}, z.policies[1].security)
        self.assertEqual({"Proxy": ["Tor"]}, z.policies[1].blocked_apps)
        self.assertEqual(["files.example/get"], z.policies[0].url_blocks)
        self.assertEqual(["intranet.example.lan", "partner.example"], sorted(z.policies[0].allow_sites))


if __name__ == "__main__":
    unittest.main()
