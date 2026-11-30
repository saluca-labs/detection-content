#!/usr/bin/env python3
"""Benign CSP behaviour harness for the 2026-11 vendor-script-at-source campaign.

Answers testable claims T2, T3 and T4 in the campaign assessment with a real browser, using
code we wrote. It never loads, reproduces or approximates the incident payload: the "second
stage" here only sets a marker, and the "outbound" calls only request a path on our own local
server.

Two local origins:
  SITE    http://127.0.0.1:<site>     plays the website operator's page, sends the CSP header
  OUTSIDE http://localhost:<outside>  plays a host the policy does not list

Evidence is taken from the OUTSIDE server's own request log (did the request leave the
browser?) and from a marker the page writes into the DOM (did the script run?). Every test is
paired with a control whose expected result is the opposite, so a harness that cannot tell the
difference fails loudly instead of passing.

  python csp_harness.py            # runs all cases, prints a table, exits 1 on any mismatch
  python csp_harness.py --json     # machine-readable

Requires a local Chrome. Set CHROME to override the path.
"""
from __future__ import annotations

import http.server
import json
import os
import re
import socketserver
import subprocess
import sys
import tempfile
import threading
import time

CHROME = os.environ.get("CHROME", r"C:/Program Files/Google/Chrome/Application/chrome.exe")
SITE_PORT, OUT_PORT = 8701, 8702
SITE = "http://127.0.0.1:%d" % SITE_PORT
OUT = "http://localhost:%d" % OUT_PORT
NONCE = "harnessnonce123"

HITS: list[str] = []          # paths requested on the OUTSIDE server
_lock = threading.Lock()

# Each case: id, what it tests, CSP header, page body, expected {"ran": bool} and/or expected
# outside hits {path_suffix: bool}.
REPORT_JS = """
<script nonce="%(n)s">
  window.__v = [];
  document.addEventListener('securitypolicyviolation', e => window.__v.push(e.effectiveDirective));
  function done(){ var m=document.createElement('pre'); m.id='result';
    m.textContent=JSON.stringify({ran: !!window.__ran, v: window.__v}); document.body.appendChild(m); }
  setTimeout(done, 1500);
</script>
""" % {"n": NONCE}

def loader(src: str) -> str:
    return ('<script nonce="%s">var s=document.createElement("script");s.src="%s";'
            'document.head.appendChild(s);</script>' % (NONCE, src))

CASES = [
    # T2: 'strict-dynamic' with a host allowlist. CSP3: the allowlist is ignored and a script
    # inserted by a nonced script is trusted, from any host.
    dict(id="T2-strict-dynamic-dynamic-insert",
         claim="nonce + strict-dynamic: a nonced loader's dynamically inserted script from an unlisted host runs",
         csp="script-src 'self' %s 'nonce-%s' 'strict-dynamic'" % (SITE, NONCE),
         body=loader(OUT + "/T2a/stage2.js"), expect_ran=True),
    dict(id="T2-control-no-strict-dynamic",
         claim="control: same policy WITHOUT strict-dynamic blocks the unlisted host",
         csp="script-src 'self' %s 'nonce-%s'" % (SITE, NONCE),
         body=loader(OUT + "/T2b/stage2.js"), expect_ran=False),
    dict(id="T2-strict-dynamic-parser-inserted",
         claim="nonce + strict-dynamic: a parser-inserted <script src> from an unlisted host without nonce is blocked",
         csp="script-src 'self' %s 'nonce-%s' 'strict-dynamic'" % (SITE, NONCE),
         body='<script src="%s/T2c/stage2.js"></script>' % OUT, expect_ran=False),
    # T3: 'unsafe-eval' lets a string become code even when script-src is host-restricted.
    dict(id="T3-unsafe-eval",
         claim="host-restricted script-src with 'unsafe-eval': eval of a string runs",
         csp="script-src 'self' 'nonce-%s' 'unsafe-eval'" % NONCE,
         body='<script nonce="%s">try{eval("window.__ran=true")}catch(e){}</script>' % NONCE, expect_ran=True),
    dict(id="T3-control-no-unsafe-eval",
         claim="control: without 'unsafe-eval', eval of a string is blocked",
         csp="script-src 'self' 'nonce-%s'" % NONCE,
         body='<script nonce="%s">try{eval("window.__ran=true")}catch(e){}</script>' % NONCE, expect_ran=False),
    # T4: which outbound channels connect-src governs, versus default-src.
    dict(id="T4-connect-src-fetch",
         claim="connect-src 'self': fetch to an unlisted host does not leave the browser",
         csp="script-src 'nonce-%s'; connect-src 'self'" % NONCE,
         body='<script nonce="%s">fetch("%s/T4a/fetch").catch(()=>{})</script>' % (NONCE, OUT),
         expect_hits={"/T4a/fetch": False}),
    dict(id="T4-control-fetch-no-connect-src",
         claim="control: with no connect-src or default-src, the same fetch leaves the browser",
         csp="script-src 'nonce-%s'" % NONCE,
         body='<script nonce="%s">fetch("%s/T4b/fetch",{mode:"no-cors"}).catch(()=>{})</script>' % (NONCE, OUT),
         expect_hits={"/T4b/fetch": True}),
    dict(id="T4-connect-src-beacon",
         claim="connect-src 'self': sendBeacon to an unlisted host does not leave the browser",
         csp="script-src 'nonce-%s'; connect-src 'self'" % NONCE,
         body='<script nonce="%s">try{navigator.sendBeacon("%s/T4c/beacon","x")}catch(e){}</script>' % (NONCE, OUT),
         expect_hits={"/T4c/beacon": False}),
    dict(id="T4-connect-src-only-image",
         claim="connect-src 'self' alone does NOT govern image loads (img-src does)",
         csp="script-src 'nonce-%s'; connect-src 'self'" % NONCE,
         body='<script nonce="%s">new Image().src="%s/T4d/img.gif"</script>' % (NONCE, OUT),
         expect_hits={"/T4d/img.gif": True}),
    dict(id="T4-default-src-image",
         claim="default-src 'self' (no img-src) governs image loads too",
         csp="default-src 'self'; script-src 'nonce-%s'" % NONCE,
         body='<script nonce="%s">new Image().src="%s/T4e/img.gif"</script>' % (NONCE, OUT),
         expect_hits={"/T4e/img.gif": False}),
]


class Quiet(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class SiteHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        case = next((c for c in CASES if self.path == "/" + c["id"]), None)
        if not case:
            self.send_response(404); self.end_headers(); return
        page = ("<!doctype html><html><head><meta charset='utf-8'>%s</head><body>%s</body></html>"
                % (REPORT_JS, case["body"])).encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Security-Policy", case["csp"])
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(page)


class OutsideHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _hit(self):
        with _lock:
            HITS.append(self.path)

    def do_GET(self):
        self._hit()
        if self.path.endswith(".js"):
            body = b"window.__ran = true;"
            ctype = "application/javascript"
        else:
            body, ctype = b"", "image/gif" if self.path.endswith(".gif") else "text/plain"
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        self._hit()
        self.send_response(204); self.end_headers()


def run_case(case: dict) -> dict:
    with _lock:
        before = len(HITS)
    out = subprocess.run(
        [CHROME, "--headless=new", "--disable-gpu", "--no-first-run", "--no-default-browser-check",
         "--disable-extensions", "--user-data-dir=" + os.path.join(tempfile.gettempdir(), "csp-harness-profile"),
         "--virtual-time-budget=4000", "--dump-dom", SITE + "/" + case["id"]],
        capture_output=True, text=True, timeout=60)
    time.sleep(0.5)
    with _lock:
        hits = HITS[before:]
    m = re.search(r'<pre id="result">(.*?)</pre>', out.stdout, re.S)
    if not m:
        return {"id": case["id"], "error": "no result marker in DOM (cannot tell is a fail)"}
    res = json.loads(m.group(1).replace("&quot;", '"'))
    got = {"id": case["id"], "ran": res["ran"], "violations": res["v"], "outside_hits": hits}
    ok = True
    if "expect_ran" in case:
        ok &= res["ran"] == case["expect_ran"]
    for path, want in case.get("expect_hits", {}).items():
        ok &= (path in hits) == want
    got["ok"] = ok
    return got


def main() -> int:
    if not os.path.exists(CHROME):
        print("Chrome not found at %s (cannot tell is a fail)" % CHROME)
        return 2
    for port, h in ((SITE_PORT, SiteHandler), (OUT_PORT, OutsideHandler)):
        threading.Thread(target=Quiet(("127.0.0.1", port), h).serve_forever, daemon=True).start()
    ver = subprocess.run([CHROME, "--version"], capture_output=True, text=True).stdout.strip() or "unknown"
    results = [dict(run_case(c), claim=c["claim"]) for c in CASES]
    if "--json" in sys.argv:
        print(json.dumps({"browser": ver, "results": results}, indent=2))
    else:
        print("browser:", ver)
        for r in results:
            mark = "PASS" if r.get("ok") else "FAIL"
            print("%s  %-36s ran=%-5s hits=%s viol=%s" % (mark, r["id"], r.get("ran"), r.get("outside_hits"), r.get("violations")))
            print("      %s" % r["claim"])
    return 0 if all(r.get("ok") for r in results) else 1


if __name__ == "__main__":
    sys.exit(main())
