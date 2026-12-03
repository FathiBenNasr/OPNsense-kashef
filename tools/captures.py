#!/usr/bin/env python3
"""Screenshot bench of the plugin page, on a real OPNsense with the plugin installed.

Usage (an account limited to the "Reporting: Kashef audit" page; its password is passed by the environment, never
written to a file):

    OPN_URL=https://firewall:443 COMPTE=user MOTDEPASSE=… python3 tools/captures.py

Only fictitious data is shown: the plugin's API answers (info, prepare, status) are intercepted in the browser and
replaced by the sanitised copy of tools/demo-config.xml (the fictitious configuration of the tests), computed by the
plugin's own sanitise(); the firewall host name is replaced by firewall.example.lan. The real configuration never
reaches the browser. Writes docs/captures/*.png.
"""
import hashlib
import importlib.util
import json
import os
import re
import sys

from playwright.sync_api import sync_playwright

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "docs", "captures")
SCRIPT = os.path.join(ROOT, "security", "kashef", "src", "opnsense", "scripts", "OPNsense", "Kashef", "kashef.py")
DEMO_AUTO = """block in log inet from {any} to {any} label "02f4bab031b57d1e30553ce08e0ec131" # Default deny / state violation rule
pass in quick on em1 inet proto tcp from {any} to {(em1)} port {443} keep state label "bf9254f32ad6a48c37a870c1f20c730e" # anti-lockout rule
"""
HIDE_HOST = """() => {
  const re = /[A-Za-z0-9-]+\\.(?:[A-Za-z0-9-]+\\.)*[a-z]{2,}(?=\\b)/g;
  const keep = /kashef\\.convergent\\.tn|example\\.(?:lan|org)|opnsense\\.org/;
  const host = location.hostname;
  document.title = 'Reporting: Kashef audit | firewall.example.lan';
  const w = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  let n;
  while ((n = w.nextNode())) {
    let t = n.nodeValue;
    if (host && t.includes(host)) { t = t.split(host).join('firewall.example.lan'); }
    t = t.replace(re, m => keep.test(m) || !m.includes('.') || /\\.(php|py|xml|json|volt|pdf)$/.test(m) ? m : 'firewall.example.lan');
    if (t !== n.nodeValue) { n.nodeValue = t; }
  }
}"""


def plugin():
    spec = importlib.util.spec_from_file_location("kashef_plugin_captures", SCRIPT)
    k = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(k)
    return k


def fake_answers():
    k = plugin()
    with open(os.path.join(ROOT, "tools", "demo-config.xml"), "rb") as fh:
        out, summary = k.sanitise(fh.read(), True, False, k.auto_rules(DEMO_AUTO))
    summary["preview"] = out.decode()
    return {
        "info_nokey": {"plugin_version": k.VERSION, "email": "admin@example.org", "hostname": "opn-demo",
                       "has_key": False},
        "info_key": {"plugin_version": k.VERSION, "email": "admin@example.org", "hostname": "opn-demo",
                     "has_key": True},
        "prepare": summary,
        "status_none": {"status": "none", "analyses": []},
        "status_done": {"status": "running", "analyses": [
            {"id": "an_" + hashlib.sha256(out).hexdigest()[:24], "sent": 1796336000, "status": "running"},
            {"id": "an_" + hashlib.sha256(out + b"1").hexdigest()[:24], "sent": 1796250000, "status": "done",
             "score": 78, "grade": "B", "alerts": [], "report": True},
            {"id": "an_" + hashlib.sha256(out + b"2").hexdigest()[:24], "sent": 1795640000, "status": "done",
             "score": 64, "grade": "C", "alerts": ["p1"], "report": True}]},
    }


def main():
    base = os.environ["OPN_URL"].rstrip("/")
    user, pw = os.environ["COMPTE"], os.environ["MOTDEPASSE"]
    fake = fake_answers()
    state = {"info": "info_nokey", "status": "status_none"}
    os.makedirs(OUT, exist_ok=True)
    with sync_playwright() as p:
        b = p.chromium.launch()
        ctx = b.new_context(ignore_https_errors=True, viewport={"width": 1280, "height": 900}, locale="en-GB")
        page = ctx.new_page()

        def answer(name):
            return lambda route: route.fulfill(status=200, content_type="application/json",
                                               body=json.dumps(fake[name() if callable(name) else name]))
        page.route("**/api/kashef/service/info*", answer(lambda: state["info"]))
        page.route("**/api/kashef/service/status*", answer(lambda: state["status"]))
        page.route("**/api/kashef/service/prepare*", answer("prepare"))
        page.route(re.compile(r".*/api/kashef/service/(send|delete|keyrequest|keystatus|keydone).*"),
                   lambda route: route.abort())                    # nothing is ever sent from the bench
        page.goto(base + "/")
        page.fill("#usernamefld", user)
        page.fill("#passwordfld", pw)
        page.click("button[name=login]")
        page.wait_for_load_state("networkidle")

        def shot(name, full=False):
            page.evaluate(HIDE_HOST)
            page.screenshot(path=os.path.join(OUT, name), full_page=full)
            print("wrote", name)

        page.goto(base + "/ui/kashef/")
        page.wait_for_selector("#kashef_keyform", state="visible")
        shot("cle.png")

        state["info"] = "info_key"
        page.goto(base + "/ui/kashef/")
        page.wait_for_selector("#prepareAct")
        page.click("#prepareAct")
        page.wait_for_selector("#kashef_review", state="visible")
        page.locator("#kashef_review").scroll_into_view_if_needed()
        shot("relecture.png")

        state["status"] = "status_done"
        page.route("**/api/kashef/service/status*", answer("status_done"))
        page.goto(base + "/ui/kashef/")
        page.wait_for_selector("#kashef_reports tbody tr")
        page.locator("#kashef_reports").scroll_into_view_if_needed()
        shot("rapports.png")
        b.close()


if __name__ == "__main__":
    sys.exit(main())
