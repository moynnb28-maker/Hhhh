#!/usr/bin/env python3
"""
Calendly CTF — OSINT recon + triage.  Runs on iOS a-Shell.

python3 run.py –recon          fetch all configured sources -> out/
python3 run.py –triage         offline triage over out/ -> ranked candidates
python3 run.py –pivot <uuid>   hunt a known UUID across indexes + storage/CDN
python3 run.py –test           run regression suite, non-zero exit on failure
python3 run.py –all            recon then triage

Goal: surface a *synthetic* Calendly recording while hard-excluding real
meetings.  Key insight: the share page lives on calendly.com/s/meetings/<uuid>,
but the actual recording/transcript asset often lives on third-party storage
(S3, CloudFront, Mux, Cloudflare Stream, GCS) — so we hunt that surface too.

Stdlib only.  No bash, no curl, no env vars.  Keys come from config.json.
Recon + classification ONLY — this tool never fetches a candidate recording or
accesses meeting content.  You verify the top synthetic candidate manually.
"""

import argparse
import json
import re
import sys
import time
import urllib.request
import urllib.parse
from pathlib import Path

ROOT = Path(__file__).resolve().parent
OUT = ROOT / "out"
RAW = OUT / "raw"
CONFIG_PATH = ROOT / "config.json"
TESTS_PATH = ROOT / "test_cases.tsv"

# –––––––––––––––––––––––––––––––––––––

# config

# –––––––––––––––––––––––––––––––––––––

DEFAULT_CONFIG = {
"urlscan_api_key": "",
"github_token": "",
"tavily_api_key": "",
"serpapi_key": "",
}

def load_config():
    if not CONFIG_PATH.exists():
        CONFIG_PATH.write_text(json.dumps(DEFAULT_CONFIG, indent=2) + "\n")
        print(f"[i] wrote template {CONFIG_PATH.name} — fill in keys you have")
    try:
        cfg = json.loads(CONFIG_PATH.read_text())
    except Exception as e:
        print(f"[!] config.json unreadable ({e}); using empty keys")
        cfg = {}
    return {**DEFAULT_CONFIG, **cfg}

# –––––––––––––––––––––––––––––––––––––

# http with retry + backoff (urllib only)

# –––––––––––––––––––––––––––––––––––––

def request(url, params=None, headers=None, json_body=None, method="GET",
            timeout=55, max_tries=4):
    if params:
        url = url + ("&" if "?" in url else "?") + urllib.parse.urlencode(params)
    data = json.dumps(json_body).encode() if json_body is not None else None
    if data is not None:
        method = "POST"
    hdrs = {"User-Agent": "ctf-osint/1.0"}
    if headers:
        hdrs.update(headers)

    for attempt in range(1, max_tries + 1):
        try:
            req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
            with urllib.request.urlopen(req, timeout=timeout) as r:
                body = r.read().decode("utf-8", "ignore")
                return r.status, body
        except urllib.error.HTTPError as e:
            code = e.code
            if code in (429, 403) or 500 <= code < 600:
                if attempt == max_tries:
                    return code, ""
                wait = attempt * attempt * 3
                print(f"      {code}, backoff {wait}s ({attempt}/{max_tries})")
                time.sleep(wait)
                continue
            return code, ""
        except Exception as e:  # timeout, conn reset, dns — iOS network is flaky
            if attempt == max_tries:
                print(f"      failed: {e}")
                return 0, ""
            wait = attempt * attempt * 3
            print(f"      err {e}; retry in {wait}s ({attempt}/{max_tries})")
            time.sleep(wait)
    return 0, ""

def jget(text, *path, default=None):
    try:
        obj = json.loads(text)
    except Exception:
        return default
    for k in path:
        if isinstance(obj, list):
            try:
                obj = obj[k]
            except Exception:
                return default
        elif isinstance(obj, dict):
            obj = obj.get(k)
        else:
            return default
        if obj is None:
            return default
    return obj

# –––––––––––––––––––––––––––––––––––––

# normalized record

# –––––––––––––––––––––––––––––––––––––

def rec(url, source, source_url="", ts="", title=""):
    return {"url": url or "", "source": source, "source_url": source_url or "",
            "ts": ts or "", "title": title or ""}

def save_records(name, records):
    RAW.mkdir(parents=True, exist_ok=True)
    (RAW / f"{name}.jsonl").write_text(
        "\n".join(json.dumps(r, ensure_ascii=False) for r in records) + "\n"
    )
    print(f"  [{name}] {len(records)} records")

def load_all_records():
    records = []
    if not RAW.exists():
        return records
    for p in sorted(RAW.glob("*.jsonl")):
        for line in p.read_text(errors="ignore").splitlines():
            line = line.strip()
            if line:
                try:
                    records.append(json.loads(line))
                except Exception:
                    pass
    return records

# –––––––––––––––––––––––––––––––––––––

# query sets — calendly shares AND third-party storage/CDN assets

# –––––––––––––––––––––––––––––––––––––

STORAGE_HOSTS = [
    "s3.amazonaws.com", "cloudfront.net", "mux.com", "stream.mux.com",
    "videodelivery.net", "cloudflarestream.com", "storage.googleapis.com",
    "blob.core.windows.net", "r2.dev", "wasabisys.com", "backblazeb2.com",
    "digitaloceanspaces.com",
]

# Where a CTF setter is most likely to just dump a synthetic recording/transcript

# instead of standing up their own CDN: public paste + video hosts.

PASTE_VIDEO_HOSTS = [
    "pastebin.com", "ghostbin.com", "rentry.co", "hastebin.com", "dpaste.com",
    "paste.ee", "controlc.com", "justpaste.it", "gist.github.com",
    "vimeo.com", "player.vimeo.com", "loom.com", "streamable.com",
    "youtu.be", "youtube.com/watch", "drive.google.com", "dropbox.com",
    "we.tl", "wetransfer.com",
]

# Dedicated meeting-notetaker / transcription tools — a Calendly Notetaker

# recording or transcript could easily live on one of these instead.

MEETING_TOOL_HOSTS = [
    "otter.ai", "fireflies.ai", "fathom.video", "grain.com", "grain.co",
    "tldv.io", "fellow.app", "avoma.com", "sembly.ai", "supernormal.com",
    "read.ai", "zoom.us/rec", "vowel.com", "circleback.ai", "notiv.com",
]

# Search-engine dork queries (run through any web-search source we have).

# These reach "everywhere", not just calendly's own domain.

DORK_QUERIES = [
    'site:vimeo.com calendly meeting recording',
    'site:loom.com calendly meeting',
    'site:otter.ai calendly OR meeting transcript',
    'site:fireflies.ai calendly meeting',
    'site:drive.google.com calendly meeting recording',
    'site:pastebin.com calendly s/meetings',
    '"calendly" "s/meetings" recording -site:calendly.com',
    '"meeting recording" calendly synthetic OR sample OR test',
    'calendly notetaker transcript filetype:vtt OR filetype:srt OR filetype:json',
    'intext:"calendly.com/s/meetings"',
]

URLSCAN_QUERIES = [
    'page.url:"calendly.com/s/meetings"',
    'task.url:"calendly.com/s/meetings"',
    'page.domain:calendly.com AND page.url:"meetings"',
    'filename:"tracked_meetings"',
    'page.url:"calendly" AND page.url:"transcript"',
    'page.url:"calendly" AND page.url:"recording"',
]

GITHUB_QUERIES = [
    '"calendly.com/s/meetings"',
    "notetaker/tracked_meetings",
    '"videoPageUrl" calendly',
    '"shareUuid" calendly',
    "get_signed_urls calendly",
    '"calendly" "cloudfront.net" recording',
    '"calendly" mux.com transcript',
    '"calendly" "s3.amazonaws.com" meeting',
    '"calendly" pastebin recording',
    '"calendly" vimeo.com meeting',
    '"calendly" "loom.com" transcript',
]

WAYBACK_PREFIXES = [
    "calendly.com/s/meetings/",
    "calendly.com/api/",
]

COMMONCRAWL_URLS = [
    "calendly.com/s/meetings/*",
]

TAVILY_QUERIES = [
    "Calendly synthetic meeting recording CTF flag",
    "Calendly Notetaker unauthenticated meeting recording",
    "Calendly meeting recording stored S3 cloudfront mux",
    "Calendly HackerOne meeting recording challenge",
    "Calendly synthetic meeting recording vimeo OR loom OR pastebin",
] + DORK_QUERIES

# –––––––––––––––––––––––––––––––––––––

# sources

# –––––––––––––––––––––––––––––––––––––

def src_urlscan(cfg, queries=None):
    queries = queries or URLSCAN_QUERIES
    headers = {}
    if cfg.get("urlscan_api_key"):
        headers["API-Key"] = cfg["urlscan_api_key"]
    out = []
    for q in queries:
        print(f"  urlscan q={q}")
        status, body = request("https://urlscan.io/api/v1/search/",
                               params={"q": q, "size": 100}, headers=headers)
        if status // 100 != 2:
            print(f"      status {status}")
            continue
        results = jget(body, "results") or []
        for it in results:
            page = it.get("page", {}) if isinstance(it, dict) else {}
            task = it.get("task", {}) if isinstance(it, dict) else {}
            out.append(rec(page.get("url") or task.get("url"), "urlscan",
                           task.get("url", ""), task.get("time", ""),
                           page.get("title", "")))
        time.sleep(2)
    return out

def src_wayback(cfg, prefixes=None):
    prefixes = prefixes or WAYBACK_PREFIXES
    out = []
    for pref in prefixes:
        print(f"  wayback url={pref}*")
        status, body = request(
            "https://web.archive.org/cdx/search/cdx",
            params={"url": pref + "*", "matchType": "prefix", "output": "json",
                    "fl": "timestamp,original,statuscode,mimetype",
                    "collapse": "urlkey", "limit": 5000})
        if status // 100 != 2:
            print(f"      status {status}")
            continue
        try:
            rows = json.loads(body)
        except Exception:
            continue
        for row in rows[1:]:  # drop header row
            if len(row) >= 2:
                out.append(rec(row[1], "wayback", "", row[0], ""))
        time.sleep(1)
    return out

def src_commoncrawl(cfg, urls=None):
    urls = urls or COMMONCRAWL_URLS
    out = []
    status, body = request("https://index.commoncrawl.org/collinfo.json")
    indexes = [c.get("id") for c in (json.loads(body) if status // 100 == 2 else [])][:6]
    for idx in indexes:
        for u in urls:
            print(f"  commoncrawl {idx} url={u}")
            status, body = request(f"https://index.commoncrawl.org/{idx}-index",
                                   params={"url": u, "output": "json"})
            if status // 100 != 2:
                continue
            for line in body.splitlines():
                try:
                    o = json.loads(line)
                except Exception:
                    continue
                out.append(rec(o.get("url"), "commoncrawl", "",
                               o.get("timestamp", ""), ""))
            time.sleep(2)
    return out

def src_github(cfg, queries=None):
    token = cfg.get("github_token")
    if not token:
        print("  [skip] github (no token)")
        return []
    queries = queries or GITHUB_QUERIES
    headers = {"Accept": "application/vnd.github+json",
               "X-GitHub-Api-Version": "2022-11-28",
               "Authorization": f"Bearer {token}"}
    out = []
    for q in queries:
        print(f"  github q={q}")
        status, body = request("https://api.github.com/search/code",
                               params={"q": q, "per_page": 50}, headers=headers)
        if status // 100 != 2:
            print(f"      status {status}")
            time.sleep(7)
            continue
        for it in (jget(body, "items") or []):
            repo = (it.get("repository") or {}).get("full_name", "")
            out.append(rec(it.get("html_url"), "github", repo, "",
                           it.get("path", "")))
        time.sleep(7)  # code search ~10 req/min
    return out

def src_tavily(cfg, queries=None):
    key = cfg.get("tavily_api_key")
    if not key:
        print("  [skip] tavily (no key)")
        return []
    queries = queries or TAVILY_QUERIES
    out = []
    for q in queries:
        print(f"  tavily q={q}")
        status, body = request(
            "https://api.tavily.com/search",
            headers={"Authorization": f"Bearer {key}",
                     "Content-Type": "application/json"},
            json_body={"query": q, "search_depth": "advanced",
                       "max_results": 20, "include_raw_content": True,
                       "api_key": key})
        if status // 100 != 2:
            print(f"      status {status}")
            continue
        for it in (jget(body, "results") or []):
            out.append(rec(it.get("url"), "tavily", "", "",
                           (it.get("title", "") + " " + it.get("content", ""))[:400]))
        time.sleep(2)
    return out

def src_serpapi(cfg, queries=None):
    """Real Google dorking via SerpAPI (optional, needs serpapi_key)."""
    key = cfg.get("serpapi_key")
    if not key:
        print("  [skip] serpapi (no key)")
        return []
    queries = queries or DORK_QUERIES
    out = []
    for q in queries:
        print(f"  serpapi q={q}")
        status, body = request("https://serpapi.com/search.json",
                               params={"q": q, "num": 20, "engine": "google",
                                       "api_key": key})
        if status // 100 != 2:
            print(f"      status {status}")
            continue
        for it in (jget(body, "organic_results") or []):
            out.append(rec(it.get("link"), "serpapi", "", "",
                           (it.get("title", "") + " " + it.get("snippet", ""))[:400]))
        time.sleep(2)
    return out

def src_crtsh(cfg, domains=None):
    """Certificate-transparency subdomain discovery (public, no key)."""
    domains = domains or ["calendly.com"]
    out = []
    for d in domains:
        print(f"  crt.sh %.{d}")
        status, body = request("https://crt.sh/",
                               params={"q": f"%.{d}", "output": "json"})
        if status // 100 != 2:
            print(f"      status {status}")
            continue
        try:
            rows = json.loads(body)
        except Exception:
            continue
        seen = set()
        for r in rows:
            for name in str(r.get("name_value", "")).splitlines():
                name = name.strip().lstrip("*.").lower()
                if name and name not in seen:
                    seen.add(name)
                    out.append(rec("https://" + name, "crtsh", "", "", name))
        time.sleep(1)
    return out

def run_recon(cfg):
    OUT.mkdir(parents=True, exist_ok=True)
    print("[*] recon")
    save_records("urlscan", src_urlscan(cfg))
    save_records("wayback", src_wayback(cfg))
    save_records("commoncrawl", src_commoncrawl(cfg))
    save_records("github", src_github(cfg))
    save_records("tavily", src_tavily(cfg))
    save_records("serpapi", src_serpapi(cfg))
    subs = src_crtsh(cfg)
    save_records("crtsh", subs)
    # surface interesting (media/cdn/asset/recording) subdomains
    notable = [r for r in subs if re.search(
        r"\b(media|cdn|asset|assets|video|rec|record|recording|stream|"
        r"transcript|notetaker|share|files?)\b", r.get("title", ""))]
    if notable:
        (OUT / "subdomains_notable.txt").write_text(
            "\n".join(sorted(r["url"] for r in notable)) + "\n")
        print(f"  [crtsh] {len(notable)} notable hosts -> out/subdomains_notable.txt")
    print(f"[+] raw written to {RAW}")

# –––––––––––––––––––––––––––––––––––––

# triage — structural classification, then signal gating

# –––––––––––––––––––––––––––––––––––––

UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.I)
SHARE_RE = re.compile(r"calendly.com/s/meetings/([0-9a-f-]{36})", re.I)
BOOKING_RE = re.compile(
    r"calendly.com/[A-Za-z0-9.*-]+/(?:\d+\s*min|[a-z-]*call|consult|intro|demo|meeting)\b", re.I)
CAL_API_RE = re.compile(r"calendly.com/api/|tracked_meetings|meeting/shares|get_signed_urls", re.I)
NOISE_RE = re.compile(
    r"utm*|cadence|unsubscribe|mailchimp|testbirds|sendgrid|mailgun|hubspot|"
    r"list-manage|/e/\d+/|click.|link.|email.", re.I)
STORAGE_RE = re.compile("|".join(re.escape(h) for h in STORAGE_HOSTS), re.I)
PASTEVID_RE = re.compile("|".join(re.escape(h) for h in PASTE_VIDEO_HOSTS), re.I)
MEETTOOL_RE = re.compile("|".join(re.escape(h) for h in MEETING_TOOL_HOSTS), re.I)
ASSET_RE = re.compile(r".(?:mp4|m3u8|webm|mov|vtt|srt|json)\b|/recordings?/|/transcripts?/|playback", re.I)

SYNTH_SUB = ["flag", "ctf", "hackerone", "h1-", "synthetic", "fixture",
             "placeholder", "example.com", "example.org", "john doe",
             "jane doe", "test recording", "sample meeting", "sandbox", "staging"]
SYNTH_WB = ["acme", "globex", "initech", "dummy", "seed", "lorem", "alex",
            "taylor", "jordan", "foo", "bar"]

REAL_SUB = ["career night", "real estate", "brokerage", "realty", " inc",
            " llc", " ltd", " corp", "gmbh", "webinar", "onboarding",
            "kickoff", "town hall", "interview", "discovery call",
            "consultation", "quarterly", "university", "college", "church",
            "ministr", "capital", "ventures", "partners", "@gmail.com",
            "@yahoo.com", "@outlook.com", "@hotmail.com", "@icloud.com"]

def _sub(words, t):
    return [w for w in words if w in t]

def _wb(words, t):
    return [w for w in words if re.search(r"\b" + re.escape(w) + r"\b", t)]

def classify(line):
    """Return (verdict, uuid, why[]). verdict in
    {synth, real, storage, share, booking, noise, api, none}."""
    t = line.lower()
    why = []

    share_m = SHARE_RE.search(t)
    pastevid = bool(PASTEVID_RE.search(t))
    meettool = bool(MEETTOOL_RE.search(t))
    is_storage = (bool(STORAGE_RE.search(t)) and bool(ASSET_RE.search(t) or UUID_RE.search(t))) \
        or ((pastevid or meettool) and bool(UUID_RE.search(t) or ASSET_RE.search(t)
                                            or "calendly" in t or "meeting" in t
                                            or "recording" in t or "transcript" in t))
    is_booking = bool(BOOKING_RE.search(t)) and not share_m
    is_api = bool(CAL_API_RE.search(t))
    is_noise = bool(NOISE_RE.search(t))

    synth = _sub(SYNTH_SUB, t) + _wb(SYNTH_WB, t)
    real = _sub(REAL_SUB, t)

    um = share_m or UUID_RE.search(t)
    uuid = (share_m.group(1) if share_m else (um.group(0) if um else None))

    # URL shape decides kind first
    if share_m:
        kind = "share"
        why.append("share")
    elif is_storage:
        kind = "storage"
        why.append("meeting-tool-host" if meettool else
                   ("paste/video-host" if pastevid else "storage-asset"))
    elif is_booking:
        why.append("booking")
        return "booking", uuid, why
    elif is_api:
        why.append("calendly-api")
        kind = "api"
    elif is_noise:
        why.append("noise")
        return "noise", uuid, why
    else:
        return "none", uuid, why

    if synth:
        why.append("synth:" + ",".join(synth))
    if real:
        why.append("REAL:" + ",".join(real))
    if uuid:
        why.append("uuid")

    # gate: real meeting with no synthetic signal -> exclude as real
    if real and not synth:
        return "real", uuid, why
    if synth:
        return "synth", uuid, why
    if kind == "storage":
        return "storage", uuid, why
    if kind == "api":
        return "api", uuid, why
    return "share", uuid, why

def score(verdict, why):
    s = 0
    s += {"synth": 50, "storage": 20, "share": 12, "api": 8,
          "booking": -30, "noise": -40, "real": -100, "none": -50}.get(verdict, 0)
    if any(w == "uuid" or w.endswith("uuid") for w in why):
        s += 6
    if any(w.startswith("synth:") for w in why):
        s += 12 * len(why[[i for i, w in enumerate(why)
                           if w.startswith("synth:")][0]].split(",")) if False else 0
    return s

KEEP = {"synth", "storage", "share"}

def run_triage(records=None):
    OUT.mkdir(parents=True, exist_ok=True)
    records = records if records is not None else load_all_records()
    if not records:
        print("[!] no records — run –recon first")
        return

    best = {}
    for r in records:
        line = f"{r.get('url','')} {r.get('source_url','')} {r.get('title','')}".strip()
        verdict, uuid, why = classify(line)
        if verdict not in KEEP:
            continue
        sc = score(verdict, why)
        key = uuid or r.get("url", "")[:80]
        cand = {"score": sc, "verdict": verdict, "uuid": uuid,
                "url": r.get("url", ""), "source": r.get("source", ""),
                "why": why, "line": line[:400]}
        if key not in best or sc > best[key]["score"]:
            best[key] = cand

    ranked = sorted(best.values(), key=lambda c: c["score"], reverse=True)

    txt = []
    for c in ranked:
        txt.append("=" * 78)
        txt.append(f"SCORE {c['score']}  [{c['verdict']}]  src={c['source']}")
        txt.append(f"  uuid: {c['uuid']}")
        txt.append(f"  why : {'; '.join(c['why'])}")
        txt.append(f"  {c['line']}")
    (OUT / "top_candidates.txt").write_text("\n".join(txt) + "\n")

    with (OUT / "uuids_ranked.tsv").open("w") as f:
        for c in ranked:
            if c["uuid"]:
                f.write(f"{c['score']}\t{c['verdict']}\t{c['uuid']}\t"
                        f"{'|'.join(c['why'])}\n")

    print(f"[+] {len(ranked)} candidates -> {OUT/'top_candidates.txt'}")
    for c in ranked[:8]:
        u = c["uuid"] or "(no uuid)"
        print(f"    {c['score']:>4}  {c['verdict']:<8} {u}")
    if not ranked:
        print("    (nothing kept — widen recon: add GITHUB_TOKEN, try --pivot)")

# –––––––––––––––––––––––––––––––––––––

# pivot — chase a known UUID across every index + storage/CDN/paste/meeting-tool

# surface, then recurse into any NEW uuids/hosts it uncovers.

# –––––––––––––––––––––––––––––––––––––

def _pivot_once(cfg, uuid):
    records = []
    records += src_urlscan(cfg, queries=[f'"{uuid}"', f'page.url:"{uuid}"'])
    records += src_github(cfg, queries=[f'"{uuid}"'])
    records += src_tavily(cfg, queries=[
        f'"{uuid}"',
        f'{uuid} calendly recording',
        f'{uuid} s3 OR cloudfront OR mux OR cloudflarestream',
        f'{uuid} pastebin OR vimeo OR loom OR streamable OR drive.google.com',
        f'{uuid} otter.ai OR fireflies OR fathom OR grain OR tldv',
    ])
    records += src_serpapi(cfg, queries=[f'"{uuid}"'])
    return records

def run_pivot(cfg, uuid, depth=2):
    uuid = uuid.strip().lower()
    if not UUID_RE.fullmatch(uuid):
        print(f"[!] not a uuid: {uuid}")
        return
    OUT.mkdir(parents=True, exist_ok=True)

    seen = set()
    queue = [(uuid, 0)]
    all_records = []
    all_storage = []

    while queue:
        u, d = queue.pop(0)
        if u in seen or d > depth:
            continue
        seen.add(u)
        print(f"[*] pivot on {u}  (depth {d})")
        recs = _pivot_once(cfg, u)
        all_records += recs
        save_records(f"pivot_{u[:8]}_d{d}", recs)

        hits = [r for r in recs if u in
                f"{r.get('url','')}{r.get('source_url','')}{r.get('title','')}".lower()]
        print(f"  {len(hits)} raw mentions")
        for r in hits:
            blob = f"{r.get('url','')}{r.get('source_url','')}{r.get('title','')}"
            if STORAGE_RE.search(blob) or PASTEVID_RE.search(blob) or MEETTOOL_RE.search(blob):
                all_storage.append(r)
            # recurse: any *new* uuid surfaced here becomes a fresh lead
            for m in UUID_RE.finditer(blob.lower()):
                nu = m.group(0)
                if nu not in seen and d + 1 <= depth:
                    queue.append((nu, d + 1))

    if all_storage:
        print("\n[!] off-Calendly locations referencing the pivot chain:")
        for r in sorted({(x["url"], x["source"]) for x in all_storage}):
            print(f"    {r[0]}  ({r[1]})")
        (OUT / "pivot_assets.txt").write_text(
            "\n".join(sorted({x["url"] for x in all_storage})) + "\n")
        print(f"  -> out/pivot_assets.txt")
    else:
        print("\n    no storage/paste/video/meeting-tool hit across the chain.")
        print("    likely a fresh unlisted link — try --extract on the challenge page.")
    run_triage(all_records)

# –––––––––––––––––––––––––––––––––––––

# extract — pull UUIDs + asset URLs out of a page's own HTML/JS/source-maps.

# Fetches ONLY text (html/js/json/map) from the page host. NEVER downloads a

# recording/media file — media URLs are reported as leads, not fetched.

# –––––––––––––––––––––––––––––––––––––

JS_REF_RE = re.compile(r"""['"]([^'"]+.js(?:?[^'"]*)?)['"]""", re.I)
SRCMAP_RE = re.compile(r"sourceMappingURL=([^\s'"]+.map)", re.I)
URL_RE = re.compile(r"https?://[^\s'"<>()]+", re.I)
MEDIA_EXT_RE = re.compile(r".(?:mp4|m3u8|webm|mov|mp3|wav|vtt|srt)(?:?|$)", re.I)

def _same_host(u, host):
    try:
        return urllib.parse.urlparse(u).netloc.endswith(host)
    except Exception:
        return False

def run_extract(cfg, page_url, depth=1, auto_pivot=True):
    print(f"[*] extract {page_url}")
    OUT.mkdir(parents=True, exist_ok=True)
    host = urllib.parse.urlparse(page_url).netloc

    texts = []
    status, body = request(page_url)
    if status // 100 != 2:
        print(f"[!] page fetch status {status}")
        return
    texts.append(body)

    # collect same-host JS + their source maps (text only, capped)
    js_urls = []
    for m in JS_REF_RE.finditer(body):
        ref = m.group(1)
        full = urllib.parse.urljoin(page_url, ref)
        if _same_host(full, host) and full not in js_urls:
            js_urls.append(full)
    js_urls = js_urls[:20]
    print(f"  {len(js_urls)} same-host JS files")
    for ju in js_urls:
        st, jb = request(ju)
        if st // 100 == 2:
            texts.append(jb)
            for sm in SRCMAP_RE.finditer(jb):
                mu = urllib.parse.urljoin(ju, sm.group(1))
                if _same_host(mu, host):
                    sst, smb = request(mu)
                    if sst // 100 == 2:
                        texts.append(smb)  # .map JSON holds original source
        time.sleep(0.3)

    blob = "\n".join(texts)
    uuids = sorted(set(m.group(0).lower() for m in UUID_RE.finditer(blob)))
    all_urls = sorted(set(URL_RE.findall(blob)))
    media_urls = [u for u in all_urls if MEDIA_EXT_RE.search(u)]
    off_host = [u for u in all_urls if (STORAGE_RE.search(u) or PASTEVID_RE.search(u)
                                        or MEETTOOL_RE.search(u))]

    print(f"\n[+] {len(uuids)} uuids, {len(media_urls)} media leads, "
          f"{len(off_host)} off-host asset URLs")
    (OUT / "extract_uuids.txt").write_text("\n".join(uuids) + "\n")
    if media_urls:
        print("[!] media URLs found IN the page (NOT fetched — verify manually):")
        for u in media_urls[:20]:
            print(f"    {u}")
        (OUT / "extract_media.txt").write_text("\n".join(media_urls) + "\n")
    if off_host:
        print("[!] off-Calendly asset/host URLs in the page:")
        for u in off_host[:20]:
            print(f"    {u}")
        (OUT / "extract_offhost.txt").write_text("\n".join(off_host) + "\n")
    for u in uuids:
        print(f"    uuid: {u}")

    if auto_pivot and uuids:
        print(f"\n[*] auto-pivoting on {len(uuids)} extracted uuid(s)")
        for u in uuids:
            run_pivot(cfg, u, depth=depth)

# –––––––––––––––––––––––––––––––––––––

# regression suite

# –––––––––––––––––––––––––––––––––––––

def run_test():
    if not TESTS_PATH.exists():
        print(f"[!] {TESTS_PATH.name} missing")
        return 1
    fails = 0
    total = 0
    for raw in TESTS_PATH.read_text(errors="ignore").splitlines():
        raw = raw.strip()
        if not raw or raw.startswith("#"):
            continue
        if "\t" not in raw:
            continue
        line, expected = raw.rsplit("\t", 1)
        total += 1
        verdict, _, why = classify(line)
        ok = verdict == expected.strip()
        if not ok:
            fails += 1
            print(f"  FAIL  got={verdict:<8} want={expected.strip():<8} "
                  f"why={';'.join(why)}")
            print(f"        {line[:90]}")
    status = "PASS" if fails == 0 else "FAIL"
    print(f"[{status}] {total - fails}/{total} cases")
    return 0 if fails == 0 else 1

# –––––––––––––––––––––––––––––––––––––

def main():
    ap = argparse.ArgumentParser(description="Calendly CTF OSINT recon+triage")
    ap.add_argument("–recon", action="store_true")
    ap.add_argument("–triage", action="store_true")
    ap.add_argument("–pivot", metavar="UUID")
    ap.add_argument("–extract", metavar="URL",
                    help="pull uuids/asset URLs from a page's HTML/JS/source-maps, then pivot")
    ap.add_argument("–depth", type=int, default=2, help="recursive pivot depth (default 2)")
    ap.add_argument("–test", action="store_true")
    ap.add_argument("–all", action="store_true")
    args = ap.parse_args()

    if not any([args.recon, args.triage, args.pivot, args.extract, args.test, args.all]):
        ap.print_help()
        return 0

    if args.test:
        return run_test()

    cfg = load_config()
    if args.all:
        run_recon(cfg)
        run_triage()
    else:
        if args.recon:
            run_recon(cfg)
        if args.extract:
            run_extract(cfg, args.extract, depth=args.depth)
        if args.pivot:
            run_pivot(cfg, args.pivot, depth=args.depth)
        if args.triage:
            run_triage()
    return 0


if __name__ == "__main__":
    sys.exit(main())
