#!/usr/bin/env python3
"""Screenshot bench of the plugin page, on a real OPNsense with the plugin installed.

Usage (an account limited to the "Reporting: Kashef audit" page; its password is passed by the environment, never
written to a file):

    OPN_URL=https://firewall:443 COMPTE=user MOTDEPASSE=… python3 tools/captures.py

Only fictitious data is shown: the plugin's API answers (info, prepare, status) are intercepted in the browser and
replaced by the sanitised copy of tools/demo-config.xml (the fictitious configuration of the tests), computed by the
plugin's own sanitise(); the firewall host name is replaced by firewall.example.lan. The real configuration never
reaches the browser. Writes docs/captures/*.png.

ABONNEMENT=1 takes one shot instead, abonnement.png: the real "Settings recommended by Kashef" section of a firewall
with a paid Zenarmor licence (the account then needs the "Reporting: Kashef recommended settings" privilege too).
Only that section is shown, read as it is; turning on and undoing are blocked in the browser, the host name masked.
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
        "visibility": {"raqib": True, "norules": False, "undo": ["crowdsec"], "items": [
            {"id": "target", "state": "on", "personal": False, "count": None},
            {"id": "ids", "state": "off", "personal": False, "count": 3},
            {"id": "crowdsec", "state": "on", "personal": False, "count": None},
            {"id": "defaultblock", "state": "on", "personal": False, "count": None},
            {"id": "rules", "state": "off", "personal": False, "count": 4},
            {"id": "unbound", "state": "off", "personal": True, "count": None}]},
        "zenarmor": {"zenarmor": True, "undo": [], "items": [
            {"id": "cti", "state": "on", "count": None, "managed": 0},
            {"id": "quic", "state": "off", "count": 2, "managed": 1, "personal": False, "blocked": None},
            {"id": "security", "state": "on", "count": 0, "managed": 0, "personal": False, "blocked": None},
            {"id": "doh", "state": "off", "count": 1, "managed": 0, "personal": False, "blocked": None},
            {"id": "advanced", "state": "off", "count": 2, "managed": 0, "personal": False, "blocked": "licence"},
            {"id": "stream", "state": "off", "count": None, "managed": 0, "personal": True, "blocked": "licence"}]},
        "watch_off": {"watch": False},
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
        page.route(re.compile(r".*/api/kashef/service/(keep|revert).*"), lambda route: route.abort())
        page.route("**/api/kashef/service/watchstate*", answer("watch_off"))
        page.route("**/api/kashef/settings/set*", lambda route: route.abort())
        page.goto(base + "/")
        page.fill("#usernamefld", user)
        page.fill("#passwordfld", pw)
        page.click("button[name=login]")
        page.wait_for_load_state("networkidle")
        if os.environ.get("ABONNEMENT") == "1":
            return subscription(page, base)

        # the account holds the audit privilege only: the real firewall must refuse it the logging page
        for api, verb, path in ((a, v, x) for a in ("visibility", "zenarmor")
                                for v, x in (("get", "get"), ("post", "apply"), ("post", "undo"))):
            r = getattr(ctx.request, verb)(base + f"/api/kashef/{api}/" + path, max_redirects=0)
            print(f"{api}/{path}", "without its privilege: HTTP", r.status)
            if r.status not in (302, 401, 403) or "items" in r.text():      # OPNsense refuses by a redirect to /
                raise SystemExit("the logging page is open to an account without its privilege")
        page.goto(base + "/ui/kashef/")
        page.wait_for_load_state("networkidle")
        print("logging section shown without its privilege:", page.locator("#kashef_visibility").is_visible())
        page.route("**/api/kashef/visibility/get*", answer("visibility"))
        page.route(re.compile(r".*/api/kashef/visibility/(apply|undo).*"), lambda route: route.abort())
        page.route("**/api/kashef/zenarmor/get*", answer("zenarmor"))
        page.route(re.compile(r".*/api/kashef/zenarmor/(apply|undo).*"), lambda route: route.abort())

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
        page.locator("#kashef_reports .kashef-pick").nth(1).check()
        page.locator("#kashef_reports .kashef-pick").nth(2).check()
        page.wait_for_timeout(6000)                                # the list is redrawn every 5 s: the ticks must stay
        if page.locator("#kashef_reports .kashef-pick:checked").count() != 2 or page.locator("#kashef_delsel").is_disabled():
            raise SystemExit("the selection was lost when the list was redrawn")
        page.locator("#kashef_delsel").scroll_into_view_if_needed()
        shot("rapports.png")
        page.locator(".kashef-rec[data-api=visibility][value=ids]").check()
        page.locator(".kashef-rec[data-api=zenarmor][value=quic]").check()
        if page.locator("#kashef_visbox input[disabled]").count() != 2 or page.locator("#recApply").is_disabled():
            raise SystemExit("licensed Zenarmor items must be greyed, ticked lines must enable the button")
        page.evaluate(HIDE_HOST)
        page.add_style_tag(content="header, footer, .navbar-fixed-top, .page-head, .page-foot {display: none !important}")
        page.locator("#kashef_visibility").screenshot(path=os.path.join(OUT, "journalisation.png"))
        print("wrote journalisation.png")
        b.close()


def subscription(page, base):
    """the real section of a firewall with a Zenarmor subscription: nothing applied, nothing undone"""
    page.route(re.compile(r".*/api/kashef/(visibility|zenarmor)/(apply|undo).*"), lambda route: route.abort())
    page.route(re.compile(r".*/api/kashef/service/(send|delete|keyrequest|keystatus|keydone|keep|revert|prepare).*"),
               lambda route: route.abort())
    page.goto(base + "/ui/kashef/")
    page.wait_for_selector("#kashef_visbox [data-api], #kashef_visbox tr", state="attached")
    page.wait_for_load_state("networkidle")
    if page.locator("#kashef_visbox input[disabled]").count():
        raise SystemExit("a Zenarmor setting is greyed: this firewall has no subscription")
    page.evaluate(HIDE_HOST)
    page.add_style_tag(content="header, footer, .navbar-fixed-top, .page-head, .page-foot {display: none !important}")
    page.locator("#kashef_visibility").screenshot(path=os.path.join(OUT, "abonnement.png"))
    print("wrote abonnement.png")


if __name__ == "__main__":
    sys.exit(main())
