#!/usr/bin/env python3
"""Vendor script watch: the authorised-change join for third-party scripts on your own pages.

Companion to campaigns/2026-11-vendor-script-at-source (detections D1 and D4). Stdlib only.

  python hunt/vendor_script_watch.py fetch        --config watch.json
  python hunt/vendor_script_watch.py poll-vendor  --config watch.json

The question it answers: did the script our visitors receive from a vendor change, and did WE
authorise that change? Neither half works alone. The vendor's change log fires on every legitimate
publish, and when the vendor lets someone act as one of your users, the log names your user. A
served-content diff fires on every experiment. Joined against YOUR OWN change record, the alert is
"a change nobody on our side made".

  fetch        GETs each script URL listed in the config, once per configured user agent, with no
               cookies and no redirects followed. Stores every distinct version as served (body,
               status, headers, SHA-256, time) under the archive directory: that archive is D4, the
               evidence of what ran, which affected organisations in November 2026 did not have.
               Compares each fetch with the previous one for the same (script, user agent). A change
               is checked against the authorised-change ledger you maintain; a change with no match
               is an ALERT. If vendor change records are configured, a served change with no vendor
               publish near it is flagged too (the file changed outside the vendor's control plane).
               Different hashes for different user agents in the same run are flagged as a HUNT.
  poll-vendor  GETs the vendor change-history URL you configure, with a bearer token read from an
               environment variable you name, and appends records it has not seen to the vendor
               change file. Each new record with no match in your ledger is an ALERT: a publish
               nobody on your side authorised, caught at the write rather than at the served file.
               This is the fallback for a vendor webhook whose coverage is unverified (assessment
               claim T1). The endpoint and its field names are vendor-specific and NOT verified by
               us; they are configuration, not code.

READ-ONLY, AND ONLY WHAT YOU CONFIGURE. Every request is a GET to a URL written in the config.
Script URLs found inside pages are never followed; redirects are recorded, not followed; fetched
JavaScript is hashed and stored, never parsed or executed. https only, except http to 127.0.0.1 or
localhost for testing.

WHAT IT CANNOT SEE. What the vendor file loads later for one class of visitor (a stage gated on
device, hour or role is not in the file you fetch). Anything that happens inside a visitor's page. A
change shorter than your fetch interval: run it every few minutes, not weekly. And a fetch from your
monitoring host is not proof of what a visitor in another region received.

CANNOT TELL IS NOT A PASS. A failed fetch, an unreadable ledger, a vendor response that does not
parse, or a config with no scripts is exit 2, never a clean result.

Exit codes: 0 nothing flagged, 1 at least one ALERT or HUNT event, 2 could not evaluate.

Events are JSON lines on stdout and appended to <state_dir>/events.jsonl, the input of the pack's
Sigma rule and its KQL and SPL (logsource product third_party_script_watch, pack-defined).

Author: Cristian Ruvalcaba and the Saluca Agentic AI Research Team, 2026-11-30. Apache-2.0.
Defensive use only.
"""
from __future__ import annotations

import argparse
import hashlib
import http.client
import json
import os
import re
import sys
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit

MAX_BODY = 10 * 1024 * 1024
DEFAULT_UA = "Mozilla/5.0 (vendor-script-watch; read-only integrity check)"
KEEP_HEADERS = ("content-type", "content-length", "etag", "last-modified", "cache-control", "age",
                "location", "content-security-policy", "server", "date", "x-cache")


class CannotTell(Exception):
    """Raised for anything that cannot be evaluated. Maps to exit 2."""


def now_utc() -> datetime:
    return datetime.now(timezone.utc)


def iso(t: datetime) -> str:
    return t.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_time(s: str) -> datetime:
    try:
        t = datetime.fromisoformat(str(s).replace("Z", "+00:00"))
    except ValueError as exc:
        raise CannotTell("unparseable time %r" % s) from exc
    if t.tzinfo is None:
        raise CannotTell("time without a timezone %r (refusing to guess)" % s)
    return t


def check_url(url: str) -> tuple[str, str, int, str]:
    u = urlsplit(url)
    if u.scheme == "https":
        pass
    elif u.scheme == "http" and u.hostname in ("127.0.0.1", "localhost"):
        pass
    else:
        raise CannotTell("refusing %r: https only (http allowed for 127.0.0.1/localhost tests)" % url)
    if not u.hostname:
        raise CannotTell("no host in %r" % url)
    path = (u.path or "/") + ("?" + u.query if u.query else "")
    return u.scheme, u.hostname, u.port or (443 if u.scheme == "https" else 80), path


def http_get(url: str, headers: dict, timeout: float = 20.0) -> tuple[int, dict, bytes]:
    """One GET. No cookies, no redirects followed, body capped."""
    scheme, host, port, path = check_url(url)
    cls = http.client.HTTPSConnection if scheme == "https" else http.client.HTTPConnection
    conn = cls(host, port, timeout=timeout)
    try:
        conn.request("GET", path, headers=headers)
        resp = conn.getresponse()
        body = resp.read(MAX_BODY + 1)
        if len(body) > MAX_BODY:
            raise CannotTell("%s: body over %d bytes" % (url, MAX_BODY))
        hdrs = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, hdrs, body
    except (OSError, http.client.HTTPException) as exc:
        raise CannotTell("%s: %s" % (url, exc)) from exc
    finally:
        conn.close()


def load_config(path: str) -> dict:
    try:
        with open(path, encoding="utf-8") as fh:
            cfg = json.load(fh)
    except (OSError, ValueError) as exc:
        raise CannotTell("config %s: %s" % (path, exc)) from exc
    base = os.path.dirname(os.path.abspath(path))
    cfg["_base"] = base
    if not cfg.get("scripts"):
        raise CannotTell("config lists no scripts; nothing would be checked")
    for s in cfg["scripts"]:
        if not s.get("name") or not s.get("url"):
            raise CannotTell("every script needs a name and a url: %r" % s)
        if not re.fullmatch(r"[A-Za-z0-9._-]+", s["name"]):
            raise CannotTell("script name %r: letters, digits, dot, dash, underscore only" % s["name"])
        check_url(s["url"])
    if "authorised_changes" not in cfg:
        raise CannotTell("config names no authorised_changes ledger; the join has no other half")
    return cfg


def rel(cfg: dict, key: str, default: str | None = None) -> str | None:
    v = cfg.get(key, default)
    if v is None:
        return None
    return v if os.path.isabs(v) else os.path.join(cfg["_base"], v)


def read_jsonl(path: str | None, required: bool) -> list[dict]:
    if not path or not os.path.exists(path):
        if required:
            raise CannotTell("missing file %s" % path)
        return []
    rows = []
    with open(path, encoding="utf-8") as fh:
        lines = fh.readlines()
    for n, line in enumerate(lines, 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        try:
            rows.append(json.loads(line))
        except ValueError as exc:
            raise CannotTell("%s line %d: %s" % (path, n, exc)) from exc
    return rows


def authorised(ledger: list[dict], script: str, sha: str | None, at: datetime) -> dict | None:
    """A ledger row authorises a change if it names the script and either pins this exact hash or
    gives a window [from, to] containing the time. Rows are written by YOUR change process, never by
    this tool and never from the vendor's log."""
    for row in ledger:
        if row.get("script") != script:
            continue
        if sha and row.get("sha256") == sha:
            return row
        if row.get("from") and row.get("to"):
            if parse_time(row["from"]) <= at <= parse_time(row["to"]):
                return row
    return None


def emit(cfg: dict, event: dict) -> None:
    line = json.dumps(event, sort_keys=True)
    print(line)
    state = rel(cfg, "state_dir", "state")
    os.makedirs(state, exist_ok=True)
    with open(os.path.join(state, "events.jsonl"), "a", encoding="utf-8") as fh:
        fh.write(line + "\n")


def cmd_fetch(cfg: dict) -> int:
    ledger = read_jsonl(rel(cfg, "authorised_changes"), required=True)
    vpath = rel(cfg, "vendor_changes")
    vendor = read_jsonl(vpath, required=False) if vpath else None
    window = timedelta(minutes=int(cfg.get("join_window_minutes", 60)))
    archive = rel(cfg, "archive_dir", "archive")
    state = rel(cfg, "state_dir", "state")
    os.makedirs(state, exist_ok=True)
    last_path = os.path.join(state, "last_seen.json")
    last = {}
    if os.path.exists(last_path):
        with open(last_path, encoding="utf-8") as fh:
            last = json.load(fh)
    flagged = False
    t = now_utc()
    for s in cfg["scripts"]:
        uas = s.get("user_agents") or [DEFAULT_UA]
        seen_this_run = {}
        for ua in uas:
            status, hdrs, body = http_get(s["url"], {"User-Agent": ua, "Accept": "*/*",
                                                     "Cache-Control": "no-cache"})
            sha = hashlib.sha256(body).hexdigest()
            # A redirect is part of what was served: hash its target into the observation.
            served = "%s %s" % (status, hdrs.get("location", "")) if 300 <= status < 400 else str(status)
            key = "%s|%s" % (s["name"], ua)
            obs = {"event": "observation", "script": s["name"], "url": s["url"], "user_agent": ua,
                   "status": status, "sha256": sha, "bytes": len(body), "served": served,
                   "observed_at": iso(t),
                   "headers": {k: v for k, v in hdrs.items() if k in KEEP_HEADERS}}
            # D4: archive every distinct version, body and metadata, before anything else.
            d = os.path.join(archive, s["name"])
            os.makedirs(d, exist_ok=True)
            bpath = os.path.join(d, sha + ".body")
            if not os.path.exists(bpath):
                with open(bpath, "wb") as fh:
                    fh.write(body)
            with open(os.path.join(d, "observations.jsonl"), "a", encoding="utf-8") as fh:
                fh.write(json.dumps(obs, sort_keys=True) + "\n")
            seen_this_run[ua] = sha
            prev = last.get(key)
            last[key] = {"sha256": sha, "served": served, "observed_at": iso(t)}
            if prev is None:
                emit(cfg, dict(obs, event="baseline", severity="info"))
                continue
            if prev["sha256"] == sha and prev.get("served") == served:
                continue
            ok = authorised(ledger, s["name"], sha, t)
            ev = dict(obs, previous_sha256=prev["sha256"], previous_observed_at=prev["observed_at"])
            if vendor is not None:
                # A vendor publish between the previous fetch and this one, or within the join
                # window of this fetch (CDN propagation and clock skew), counts as "seen".
                since = parse_time(prev["observed_at"])
                near = [v for v in vendor
                        if v.get("script") == s["name"] and v.get("time")
                        and (since <= parse_time(v["time"]) <= t
                             or abs(parse_time(v["time"]) - t) <= window)]
                ev["vendor_publish_seen"] = bool(near)
            if ok:
                emit(cfg, dict(ev, event="served_change_authorised", severity="info",
                               authorised_by=ok.get("approved_by"), ticket=ok.get("ticket")))
            else:
                flagged = True
                emit(cfg, dict(ev, event="served_change_unauthorised", severity="alert"))
            if vendor is not None and not ev["vendor_publish_seen"]:
                flagged = True
                emit(cfg, dict(ev, event="served_change_without_vendor_publish", severity="alert"))
        if len(set(seen_this_run.values())) > 1:
            flagged = True
            emit(cfg, {"event": "served_content_differs_by_user_agent", "severity": "hunt",
                       "script": s["name"], "url": s["url"], "observed_at": iso(t),
                       "by_user_agent": seen_this_run})
    with open(last_path, "w", encoding="utf-8") as fh:
        json.dump(last, fh, indent=1, sort_keys=True)
    return 1 if flagged else 0


def dig(obj, dotted: str):
    for part in dotted.split(".") if dotted else []:
        if not isinstance(obj, dict) or part not in obj:
            raise CannotTell("vendor response has no %r (field mapping is configuration; check it)" % dotted)
        obj = obj[part]
    return obj


def cmd_poll_vendor(cfg: dict) -> int:
    vp = cfg.get("vendor_poll")
    if not vp:
        raise CannotTell("config has no vendor_poll section")
    for k in ("url", "token_env", "script", "id_field", "time_field"):
        if not vp.get(k):
            raise CannotTell("vendor_poll needs %s" % k)
    token = os.environ.get(vp["token_env"])
    if not token:
        raise CannotTell("environment variable %s is not set (the token is never read from config)"
                         % vp["token_env"])
    status, _, body = http_get(vp["url"], {"Authorization": "Bearer " + token,
                                           "Accept": "application/json", "User-Agent": DEFAULT_UA})
    if status != 200:
        raise CannotTell("vendor change history returned HTTP %d" % status)
    try:
        data = json.loads(body)
    except ValueError as exc:
        raise CannotTell("vendor change history is not JSON") from exc
    records = dig(data, vp.get("records_path", ""))
    if not isinstance(records, list):
        raise CannotTell("vendor records at %r are not a list" % vp.get("records_path", ""))
    vpath = rel(cfg, "vendor_changes", "vendor-changes.jsonl")
    known = {str(r.get("id")) for r in read_jsonl(vpath, required=False)}
    ledger = read_jsonl(rel(cfg, "authorised_changes"), required=True)
    flagged = False
    for r in records:
        rid = str(dig(r, vp["id_field"]))
        if rid in known:
            continue
        rec = {"id": rid, "script": vp["script"], "time": iso(parse_time(dig(r, vp["time_field"]))),
               "actor": str(dig(r, vp["actor_field"])) if vp.get("actor_field") else None,
               "source": "poll"}
        with open(vpath, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec, sort_keys=True) + "\n")
        known.add(rid)
        # The vendor's actor is recorded but never trusted: under impersonation it names your user.
        if authorised(ledger, rec["script"], None, parse_time(rec["time"])):
            emit(cfg, dict(rec, event="vendor_publish_authorised", severity="info"))
        else:
            flagged = True
            emit(cfg, dict(rec, event="vendor_publish_unauthorised", severity="alert"))
    return 1 if flagged else 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("command", choices=("fetch", "poll-vendor"))
    ap.add_argument("--config", required=True)
    a = ap.parse_args(argv)
    cfg = None
    try:
        cfg = load_config(a.config)
        return cmd_fetch(cfg) if a.command == "fetch" else cmd_poll_vendor(cfg)
    except CannotTell as exc:
        ev = {"event": "cannot_tell", "severity": "error", "detail": str(exc), "command": a.command,
              "observed_at": iso(now_utc())}
        # A blind monitor must be as visible as an alert: record it where the rules read, when the
        # config got far enough to say where that is.
        if cfg is not None:
            emit(cfg, ev)
        else:
            print(json.dumps(ev, sort_keys=True))
        return 2


if __name__ == "__main__":
    sys.exit(main())
