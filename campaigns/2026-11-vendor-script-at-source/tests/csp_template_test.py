#!/usr/bin/env python3
"""Prove that each CSP template in ../csp/ does what its comment block claims, in a real browser.

Companion to csp_harness.py (which answers the assessment's T2-T4 against hand-written policies).
This file loads the SHIPPED template files, fills their placeholders with local test origins, and
checks each claim against a control policy whose expected result is the opposite. A template that
stopped blocking, or a harness that cannot tell blocked from allowed, fails.

It never loads, reproduces or approximates the incident payload. The "changed vendor script" here
is ours: it sets DOM markers, inserts a marker script from a second local origin, calls eval on a
marker assignment, and requests paths on our own local server. Nothing leaves the machine.

Three local origins, plus the report collector on the site origin:
  SITE     http://127.0.0.1:8711   the operator's page; sends the template's headers
  VENDOR   http://127.0.0.1:8713   the allowed vendor origin, serving vendor.js
  OUTSIDE  http://localhost:8712   a host no template lists

Evidence: the OUTSIDE server's own request log (did a request leave the browser?), DOM markers
(did a script run?), and the violation reports the browser POSTed to SITE/csp-reports.

  python csp_template_test.py           # table; exit 1 on any mismatch, 2 if it cannot run
  python csp_template_test.py --json    # machine-readable, includes captured report bodies
"""
from __future__ import annotations

import http.server
import json
import os
import re
import shutil
import socketserver
import subprocess
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
CSP_DIR = os.path.join(os.path.dirname(HERE), "csp")
CHROME = os.environ.get("CHROME", "C:/Program Files/Google/Chrome/Application/chrome.exe")
SITE_PORT, OUT_PORT, VENDOR_PORT = 8711, 8712, 8713
SITE = "http://127.0.0.1:%d" % SITE_PORT
OUT = "http://localhost:%d" % OUT_PORT
VENDOR = "http://127.0.0.1:%d" % VENDOR_PORT
NONCE = "templatenonce456"
REPORT_ENDPOINT = SITE + "/csp-reports"

HITS: list[str] = []
REPORTS: list[dict] = []
_lock = threading.Lock()


def load_template(name: str, strip_report_to: bool = False) -> list[tuple[str, str]]:
    """Return [(header, value)] from a template file, placeholders filled for the test origins.

    strip_report_to removes the report-to directive and the Reporting-Endpoints header, leaving
    report-uri. Used ONLY by the delivery cases: Chrome ignores report-uri when report-to is present,
    and in headless Chrome 158 we could not get a Reporting API (report-to) delivery to arrive inside
    the test window, with or without --short-reporting-delay. So delivery and the JSON field names
    are proved on the report-uri path; the report-to path is proved only up to the browser's
    violation decision (the in-page securitypolicyviolation event). See the README.
    """
    fill = {"{{NONCE}}": NONCE, "{{VENDOR_SCRIPT}}": VENDOR, "{{VENDOR_CONNECT}}": VENDOR,
            "{{REPORT_ENDPOINT}}": REPORT_ENDPOINT, "{{PAYMENT_FRAME}}": VENDOR,
            "{{PAYMENT_CONNECT}}": ""}
    headers = []
    for line in open(os.path.join(CSP_DIR, name), encoding="utf-8"):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        k, _, v = line.partition(":")
        for ph, val in fill.items():
            v = v.replace(ph, val)
        if "{{" in v:
            raise SystemExit("unreplaced placeholder in %s: %s" % (name, v))
        k = k.strip()
        if strip_report_to:
            if k.lower() == "reporting-endpoints":
                continue
            v = re.sub(r";\s*report-to\s+\S+", "", v)
        headers.append((k, re.sub(r"\s+", " ", v).strip()))
    if not any(k.lower().startswith("content-security-policy") for k, _ in headers):
        raise SystemExit("%s has no Content-Security-Policy header line" % name)
    return headers


# Controls. Each is the policy a test case must behave OPPOSITELY under.
# WEAK: the shape of the vendor's documented example (nonce + 'strict-dynamic' + host allowlist,
# connect-src only, no default-src), with 'unsafe-eval' added because Report URI says the vendor's
# documentation once told customers to allow it (unverified against the docs; see README).
WEAK = [("Content-Security-Policy",
         "script-src 'self' %s 'nonce-%s' 'strict-dynamic' 'unsafe-eval'; connect-src 'self' %s"
         % (VENDOR, NONCE, VENDOR))]
NONE: list[tuple[str, str]] = []

# Vendor behaviours. All benign markers. `a` selects one.
VENDOR_JS = {
    "none": "window.__vendor=true;",
    "stage2": ("window.__vendor=true;var s=document.createElement('script');"
               "s.src='%s/stage2.js';document.head.appendChild(s);" % OUT),
    "eval": "window.__vendor=true;try{eval('window.__eval=true')}catch(e){}",
    "fetch": "window.__vendor=true;fetch('%s/fetch',{mode:'no-cors'}).catch(function(){});" % OUT,
    "beacon": "window.__vendor=true;try{navigator.sendBeacon('%s/beacon','x')}catch(e){}" % OUT,
    "image": "window.__vendor=true;new Image().src='%s/img.gif';" % OUT,
}

PAGE = """<!doctype html><html><head><meta charset="utf-8">
<script nonce="%(n)s">
  window.__v=[];
  document.addEventListener('securitypolicyviolation', function(e){window.__v.push(e.effectiveDirective)});
  window.__own=true;
  setTimeout(function(){var m=document.createElement('pre');m.id='result';
    m.textContent=JSON.stringify({own:!!window.__own,vendor:!!window.__vendor,stage2:!!window.__stage2,
      evalran:!!window.__eval,v:window.__v});document.body.appendChild(m);},1500);
</script>
%(tag)s
</head><body></body></html>"""


def vendor_tag(action: str, nonced: bool) -> str:
    n = ' nonce="%s"' % NONCE if nonced else ""
    return '<script%s src="%s/vendor.js?a=%s"></script>' % (n, VENDOR, action)


# Each case: template, vendor action, whether the vendor tag carries the nonce (the vendor's example
# nonces its snippet tag; template 03 says never to), expected markers and outside hits under the
# template, the control policy, and expected markers and hits under the control.
CASES = [
    # Template 02, enforcing, vendor pages.
    dict(id="02-vendor-still-runs", tpl="02-vendor-pages-enforcing.csp", a="none", nonced=False,
         claim="02 does not break the allowed vendor origin",
         expect={"vendor": True}, control=NONE, cexpect={"vendor": True}, same_ok=True),
    dict(id="02-second-stage-blocked", tpl="02-vendor-pages-enforcing.csp", a="stage2", nonced=True,
         claim="02 blocks a second stage on an unlisted host inserted by the nonced vendor script",
         expect={"vendor": True, "stage2": False}, hits={"/stage2.js": False},
         control=WEAK, cexpect={"stage2": True}, chits={"/stage2.js": True}),
    dict(id="02-eval-blocked", tpl="02-vendor-pages-enforcing.csp", a="eval", nonced=True,
         claim="02 blocks eval of a string inside the allowed vendor script",
         expect={"vendor": True, "evalran": False}, control=WEAK, cexpect={"evalran": True}),
    dict(id="02-fetch-blocked", tpl="02-vendor-pages-enforcing.csp", a="fetch", nonced=True,
         claim="02 stops a fetch from the vendor script to an unlisted host leaving the browser",
         expect={"vendor": True}, hits={"/fetch": False}, control=NONE, chits={"/fetch": True}),
    dict(id="02-beacon-blocked", tpl="02-vendor-pages-enforcing.csp", a="beacon", nonced=True,
         claim="02 stops a sendBeacon from the vendor script to an unlisted host",
         expect={"vendor": True}, hits={"/beacon": False}, control=NONE, chits={"/beacon": True}),
    dict(id="02-image-blocked", tpl="02-vendor-pages-enforcing.csp", a="image", nonced=True,
         claim="02 stops an image request to an unlisted host (img-src and default-src cover it; connect-src alone would not)",
         expect={"vendor": True}, hits={"/img.gif": False}, control=WEAK, chits={"/img.gif": True}),
    # Template 03, enforcing, payment and login pages.
    dict(id="03-vendor-tag-blocked", tpl="03-payment-and-login-pages-enforcing.csp", a="none",
         nonced=False, claim="03 blocks a vendor script tag left on the page; own nonced script runs",
         expect={"own": True, "vendor": False}, control=NONE, cexpect={"vendor": True}),
    # Template 01, report-only: nothing blocked, but the browser reports what 02 would block.
    dict(id="01-second-stage-reported", tpl="01-vendor-pages-report-only.csp", a="stage2", nonced=True,
         claim="01 blocks nothing but reports the second stage (script-src-elem)",
         expect={"stage2": True}, hits={"/stage2.js": True}, viol="script-src-elem",
         control=NONE, cviol_none=True),
    dict(id="01-image-reported", tpl="01-vendor-pages-report-only.csp", a="image", nonced=True,
         claim="01 reports an image request to an unlisted host (img-src)",
         expect={"vendor": True}, hits={"/img.gif": True}, viol="img-src",
         control=NONE, cviol_none=True),
    dict(id="01-eval-reported", tpl="01-vendor-pages-report-only.csp", a="eval", nonced=True,
         claim="01 reports eval inside the vendor script (script-src, blocked 'eval')",
         expect={"evalran": True}, viol="script-src", control=NONE, cviol_none=True),
    # Delivery. The same templates with report-to stripped (see load_template): the browser POSTs a
    # report-uri JSON body to the collector, with the field names the hunts read.
    dict(id="01-report-uri-delivered", tpl="01-vendor-pages-report-only.csp", strip=True, a="image",
         nonced=True, claim="01 (report-uri path): a report reaches the collector, disposition report",
         expect={"vendor": True}, hits={"/img.gif": True}, report="img-src", disposition="report",
         control=NONE, creport_none=True),
    dict(id="02-report-uri-delivered", tpl="02-vendor-pages-enforcing.csp", strip=True, a="stage2",
         nonced=True, claim="02 (report-uri path): a blocked second stage is reported, disposition enforce",
         expect={"stage2": False}, hits={"/stage2.js": False}, report="script-src-elem",
         disposition="enforce", control=WEAK, cexpect={"stage2": True}, creport_none=True),
    dict(id="02-eval-report-uri-delivered", tpl="02-vendor-pages-enforcing.csp", strip=True, a="eval",
         nonced=True, claim="02 (report-uri path): blocked eval is reported with blocked-uri 'eval'",
         expect={"evalran": False}, report="blocked-uri=eval", disposition="enforce",
         control=WEAK, cexpect={"evalran": True}, creport_none=True),
]

# Field names the KQL and SPL read from a report-uri body. The delivery cases fail if Chrome's
# report lacks any of them.
REPORT_URI_FIELDS = {"document-uri", "effective-directive", "violated-directive", "blocked-uri",
                     "disposition", "original-policy"}

CURRENT: dict = {}


class Quiet(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class SiteHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        c = CURRENT.get("case")
        if not c or self.path != "/" + CURRENT["slot"]:
            self.send_response(404)
            self.end_headers()
            return
        page = (PAGE % {"n": NONCE, "tag": vendor_tag(c["a"], c["nonced"])}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        for k, v in CURRENT["headers"]:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(page)

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n).decode("utf-8", "replace")
        with _lock:
            REPORTS.append({"slot": CURRENT.get("slot"), "content_type": self.headers.get("Content-Type"),
                            "body": body})
        self.send_response(204)
        self.end_headers()


class OutsideHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _hit(self):
        with _lock:
            HITS.append(self.path)

    def do_GET(self):
        self._hit()
        body = b"window.__stage2=true;" if self.path.endswith(".js") else b""
        self.send_response(200)
        self.send_header("Content-Type", "application/javascript" if body else "image/gif")
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        self._hit()
        self.send_response(204)
        self.end_headers()


class VendorHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        m = re.match(r"^/vendor\.js\?a=(\w+)$", self.path)
        js = VENDOR_JS.get(m.group(1)) if m else None
        if js is None:
            self.send_response(404)
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Type", "application/javascript")
        self.end_headers()
        self.wfile.write(js.encode())


def reported_directives(slot: str) -> list[str]:
    """Effective directives named in reports received for this slot, from either report format.

    A report-uri body missing any REPORT_URI_FIELDS is recorded as MISSING-FIELDS, which no case
    expects, so a schema change in the browser fails the run."""
    out = []
    with _lock:
        mine = [r for r in REPORTS if r["slot"] == slot]
    for r in mine:
        try:
            data = json.loads(r["body"])
        except ValueError:
            out.append("UNPARSEABLE")
            continue
        items = data if isinstance(data, list) else [data]
        for it in items:
            if "csp-report" in it:                      # report-uri (application/csp-report)
                body = it["csp-report"]
                if not REPORT_URI_FIELDS <= set(body):
                    out.append("MISSING-FIELDS")
                    continue
                out.append(body["effective-directive"])
                out.append("disposition=" + body["disposition"])
                if "://" not in body["blocked-uri"]:          # keyword values: eval, inline, ...
                    out.append("blocked-uri=" + body["blocked-uri"])
            elif it.get("type") == "csp-violation":     # Reporting API (application/reports+json)
                out.append(it.get("body", {}).get("effectiveDirective", "?"))
    return out


def run_page(case: dict, headers: list, slot: str, profile: str) -> dict:
    CURRENT.update(case=case, headers=headers, slot=slot)
    with _lock:
        before = len(HITS)
    out = subprocess.run(
        [CHROME, "--headless=new", "--disable-gpu", "--no-first-run", "--no-default-browser-check",
         "--disable-extensions", "--user-data-dir=" + profile, "--virtual-time-budget=4000",
         "--dump-dom", SITE + "/" + slot],
        capture_output=True, text=True, timeout=60)
    time.sleep(1.0)    # let in-flight report POSTs land
    with _lock:
        hits = [h.split("?")[0] for h in HITS[before:]]
    m = re.search(r'<pre id="result">(.*?)</pre>', out.stdout, re.S)
    if not m:
        return {"error": "no result marker in DOM (cannot tell is a fail)"}
    res = json.loads(m.group(1).replace("&quot;", '"'))
    res["hits"] = hits
    res["reports"] = reported_directives(slot)
    return res


def check(res: dict, c: dict, control: bool) -> bool:
    """Apply a case's expectations to one run. control=True reads the c* keys."""
    if "error" in res:
        return False
    pre = "c" if control else ""
    ok = all(res.get(k) == v for k, v in c.get(pre + "expect", {}).items())
    ok &= all((p in res["hits"]) == want for p, want in c.get(pre + "hits", {}).items())
    if not control:
        if c.get("viol"):
            ok &= c["viol"] in res["v"]
        if c.get("report"):
            ok &= c["report"] in res["reports"]
        if c.get("disposition"):
            ok &= ("disposition=" + c["disposition"]) in res["reports"]
    if c.get(pre + "viol_none"):
        ok &= not res["v"]
    if c.get(pre + "report_none"):
        ok &= not res["reports"]
    return ok


def main() -> int:
    if not os.path.exists(CHROME):
        print("Chrome not found at %s (cannot tell is a fail)" % CHROME)
        return 2
    for port, h in ((SITE_PORT, SiteHandler), (OUT_PORT, OutsideHandler), (VENDOR_PORT, VendorHandler)):
        threading.Thread(target=Quiet(("127.0.0.1", port), h).serve_forever, daemon=True).start()
    ver = subprocess.run([CHROME, "--version"], capture_output=True,
                         text=True).stdout.strip() or "unknown"
    profile = tempfile.mkdtemp(prefix="csp-template-test-")
    results = []
    try:
        for c in CASES:
            t = run_page(c, load_template(c["tpl"], c.get("strip", False)), c["id"] + "-t", profile)
            k = run_page(c, c["control"], c["id"] + "-c", profile)
            t_ok, k_ok = check(t, c, False), check(k, c, True)
            # The control must differ from the template on at least one observed fact, unless the
            # case is a deliberate does-not-break check (same_ok).
            differs = c.get("same_ok") or any(t.get(x) != k.get(x) for x in ("stage2", "evalran", "vendor")) \
                or t.get("hits") != k.get("hits") or bool(t.get("reports")) != bool(k.get("reports"))                 or bool(t.get("v")) != bool(k.get("v"))
            results.append({"id": c["id"], "claim": c["claim"], "template": t, "control": k,
                            "ok": bool(t_ok and k_ok and differs)})
    finally:
        shutil.rmtree(profile, ignore_errors=True)
    if "--json" in sys.argv:
        with _lock:
            print(json.dumps({"browser": ver, "results": results, "raw_reports": REPORTS}, indent=2))
    else:
        print("browser:", ver)
        for r in results:
            t, k = r["template"], r["control"]
            print("%s  %-28s tpl=%s ctl=%s" % ("PASS" if r["ok"] else "FAIL", r["id"],
                                              _short(t), _short(k)))
            print("      %s" % r["claim"])
    return 0 if all(r["ok"] for r in results) else 1


def _short(r: dict) -> str:
    if "error" in r:
        return r["error"]
    flags = "".join(k[0] for k in ("own", "vendor", "stage2", "evalran") if r.get(k))
    return "[%s hits=%s viol=%s rep=%s]" % (flags, r.get("hits"), r.get("v"), r.get("reports"))


if __name__ == "__main__":
    sys.exit(main())
