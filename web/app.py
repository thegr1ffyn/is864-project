"""Web UI for Felix, the agentic Android pentest.

    cp .env.example .env            # then edit it (auth + model); see README
    uvicorn web.app:app             # http://127.0.0.1:8000

Client-facing console: upload an APK (or scan the bundled sample app), watch the assessment live,
read the report. The pipeline is decompile -> scanner baseline -> Claude agent -> report; the UI
shows it as "automated checks" and "AI security review" and never names the scanner, shows raw
scanner output, shell commands or cost (see scrub / client_event). The agent-vs-baseline
comparison is still written to scans/<id>/eval.json and available from pipeline/evaluate.py.
Each scan is a self-contained folder under scans/<id>/. Markup is rendered here; styling and
behaviour live in web/static/app.css and app.js.

Scope: your own test apps only, static analysis only. The agent runs tools with
permission_mode=bypassPermissions, so only point it at apps you trust.

Self-check of the pure helpers:  python3 web/app.py
"""
import asyncio
import html
import json
import os
import re
import shutil
import sys
import time
import uuid
from contextlib import asynccontextmanager
import xml.etree.ElementTree as ET
from datetime import datetime
from difflib import SequenceMatcher
from pathlib import Path
from urllib.parse import quote, urlparse

from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse, RedirectResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "pipeline"))
import evaluate as ev        # noqa: E402
import decompile             # noqa: E402
import run_baseline          # noqa: E402
import run_secrets           # noqa: E402
import coverage as cov       # noqa: E402
import cert                  # noqa: E402
import run_agent             # noqa: E402

# On WSL, keep scans off /mnt/* (drvfs): per-file I/O there is slow, and a real app is tens of
# thousands of files. Set SCANS_DIR to a native path (e.g. ~/pentest-scans) to speed every stage.
SCANS = Path(os.path.expanduser(os.environ.get("SCANS_DIR") or (ROOT / "scans")))
TESTAPPS = ROOT / "testapps"
SCANS.mkdir(parents=True, exist_ok=True)
STATIC = ROOT / "web" / "static"
VER = int(max(f.stat().st_mtime for f in STATIC.iterdir()))  # cache-buster: browsers refetch CSS/JS after an edit

SEVS = ["Critical", "High", "Medium", "Low", "Info"]
PHASES = [("decompile", "Unpack app"), ("baseline", "Automated checks"), ("agent", "AI security review"), ("done", "Report")]
ACTIVE = ("queued", "running")
LOG_CAP = 200          # tool-output lines shown per phase before the feed stops echoing them
SCANNER = re.compile(r"semgrep(?: baseline)?(?: \([^)]*\))?", re.I)
TOOL_DIRS = re.compile(r"\b(?:jadx/sources|jadx|apktool)/")   # decompiler folder prefixes on file paths
RISK = {"Critical": "Critical", "High": "High", "Medium": "Medium", "Low": "Low", "Info": "Informational"}
AREAS = {"MASVS-STORAGE": "Data storage", "MASVS-CRYPTO": "Cryptography", "MASVS-AUTH": "Authentication",
         "MASVS-NETWORK": "Network communication", "MASVS-PLATFORM": "Platform interaction",
         "MASVS-CODE": "Code quality", "MASVS-RESILIENCE": "Resilience", "MASVS-PRIVACY": "Privacy"}
SCAN_ID = re.compile(r"^[0-9a-f]{8}$")

ANDROID = "{http://schemas.android.com/apk/res/android}"
SEVERITY_BANDS = [  # CVSS 4.0 qualitative scale, with what each rating means for the app's owner
    ("Critical", "9.0 – 10.0", "Directly exposes user data, credentials or money with little effort. Fix before release."),
    ("High", "7.0 – 8.9", "Serious exposure that needs a condition an attacker can realistically meet. Fix in the current cycle."),
    ("Medium", "4.0 – 6.9", "Weakens a protection or needs unusual access. Plan the fix."),
    ("Low", "0.1 – 3.9", "Small exposure with limited impact. Fix when the code is next touched."),
    ("Info", "0.0", "No direct security impact; recorded as a hardening note."),
]
SOURCE_MAX = 500_000   # bytes; larger files are not rendered in the code viewer
SENSITIVE_PERMS = {"READ_CONTACTS", "WRITE_CONTACTS", "READ_SMS", "SEND_SMS", "RECEIVE_SMS", "CAMERA", "RECORD_AUDIO",
                   "ACCESS_FINE_LOCATION", "ACCESS_COARSE_LOCATION", "ACCESS_BACKGROUND_LOCATION", "READ_PHONE_STATE",
                   "CALL_PHONE", "READ_CALL_LOG", "GET_ACCOUNTS", "READ_CALENDAR", "BODY_SENSORS",
                   "READ_EXTERNAL_STORAGE", "WRITE_EXTERNAL_STORAGE", "MANAGE_EXTERNAL_STORAGE", "READ_MEDIA_IMAGES",
                   "SYSTEM_ALERT_WINDOW", "REQUEST_INSTALL_PACKAGES"}
# OWASP MASVS v2 controls (titles shortened). ASSESSED = the ones this static method looks at; the
# rest need dynamic testing, the backend, or a privacy review, and are shown as "not assessed".
MASVS = {
    "MASVS-STORAGE": [("1", "Sensitive data is stored securely"), ("2", "Sensitive data is not leaked")],
    "MASVS-CRYPTO": [("1", "Strong, current cryptography is used correctly"), ("2", "Keys are managed properly")],
    "MASVS-AUTH": [("1", "Secure authentication and authorisation protocols"),
                   ("2", "Local authentication is done securely"),
                   ("3", "Sensitive operations need extra authentication")],
    "MASVS-NETWORK": [("1", "All network traffic is secured"), ("2", "Identity pinning for the app's own endpoints")],
    "MASVS-PLATFORM": [("1", "IPC mechanisms are used securely"), ("2", "WebViews are used securely"),
                       ("3", "The user interface is used securely")],
    "MASVS-CODE": [("1", "An up-to-date platform version is required"), ("2", "App updates can be enforced"),
                   ("3", "No components with known vulnerabilities"), ("4", "Untrusted input is validated and sanitised")],
    "MASVS-RESILIENCE": [("1", "Platform integrity is validated"), ("2", "Anti-tampering mechanisms"),
                         ("3", "Anti-static-analysis mechanisms"), ("4", "Anti-dynamic-analysis techniques")],
    "MASVS-PRIVACY": [("1", "Access to sensitive data is minimised"), ("2", "Identification of the user is prevented"),
                      ("3", "Data collection is transparent"), ("4", "Users control their data")],
}
ASSESSED = {"MASVS-STORAGE-1", "MASVS-STORAGE-2", "MASVS-CRYPTO-1", "MASVS-CRYPTO-2", "MASVS-NETWORK-1",
            "MASVS-PLATFORM-1", "MASVS-PLATFORM-2", "MASVS-CODE-4", "MASVS-RESILIENCE-4"}
HINTS = [
    ("not found on path", "An analysis tool is missing on the server. See the setup section of the README."),
    ("no sources/", "The file could not be decompiled. Check that it is a complete, valid APK."),
    ("semgrep failed", "The automated checks need network access on their first run, to download their rules."),
    ("did not write report.json", "The review stopped before the report was written. Scan the app again; very large apps may need a higher max_turns in pipeline/run_agent.py."),
    ("login", "The AI reviewer could not sign in. Stop the server, run `source pipeline/env.sh`, and start it again from that shell."),
    ("api key", "The AI reviewer could not sign in. Stop the server, run `source pipeline/env.sh`, and start it again from that shell."),
    ("authenticat", "The AI reviewer could not sign in. Stop the server, run `source pipeline/env.sh`, and start it again from that shell."),
]


def read_json(p: Path):
    return json.loads(p.read_text(encoding="utf-8")) if p.is_file() else None


@asynccontextmanager
async def lifespan(_app):
    # Jobs die with the server. Un-stick scans a previous run left "running" so their pages settle.
    for m in SCANS.glob("*/meta.json"):
        meta = read_json(m)
        if meta.get("status") in ACTIVE:
            meta["status"] = "interrupted"
            m.write_text(json.dumps(meta), encoding="utf-8")
    yield


app = FastAPI(title="Felix", lifespan=lifespan)
app.mount("/static", StaticFiles(directory=STATIC), name="static")
JOBS: dict[str, "Job"] = {}


# ----------------------------------------------------------------------------- helpers
def esc(s) -> str:
    return html.escape(str(s))


def scrub(s) -> str:
    """Client-facing text never names the scanner behind the automated checks, or our tool folders."""
    s = SCANNER.sub(lambda m: "Automated checks" if m.start() == 0 else "automated checks", str(s))
    return TOOL_DIRS.sub("", s)


def client_report(rep: dict | None) -> dict | None:
    if not rep:
        return rep
    rep = json.loads(scrub(json.dumps(rep)))
    for f in rep.get("findings", []):
        f["severity"] = sev_of(f)
    return rep


def client_event(e: dict) -> dict | None:
    """An event as it goes to the live feed: the real work — actual shell commands, scanner output and
    scanner names — in every view. Only the cost/turns summary is dropped (it's shown elsewhere)."""
    if e["kind"] == "result":
        return None
    return e


def scan_dir(scan_id: str) -> Path:
    """Path of a scan. The id comes from the URL, so reject anything that is not our format."""
    if not SCAN_ID.match(scan_id):
        raise HTTPException(404, "Unknown scan")
    return SCANS / scan_id


def clean_name(s: str) -> str:
    return "".join(ch for ch in s if ch.isalnum() or ch in "-_")[:40] or "app"


def cvss_band(score) -> str | None:
    """The CVSS 4.0 qualitative rating for a base score, or None when there is no usable score."""
    try:
        score = float(score)
    except (TypeError, ValueError):
        return None
    return "Critical" if score >= 9 else "High" if score >= 7 else "Medium" if score >= 4 else "Low" if score > 0 else "Info"


def sev_of(f: dict) -> str:
    """Severity is the CVSS band of the score when there is one, so a label never contradicts its score."""
    return cvss_band(f.get("cvss_score")) or (f.get("severity") if f.get("severity") in SEVS else "Info")


def sev_counts(report: dict | None) -> dict:
    counts = dict.fromkeys(SEVS, 0)
    for f in (report or {}).get("findings", []):
        counts[sev_of(f)] += 1
    return counts


def sorted_findings(report: dict) -> list:
    return sorted(report.get("findings", []), key=lambda f: SEVS.index(sev_of(f)))


def fmt_dur(sec) -> str:
    if sec is None:
        return ""
    sec = int(sec)
    return f"{sec // 60}m {sec % 60:02d}s" if sec >= 60 else f"{sec}s"


def ago(ts) -> str:
    if not ts:
        return ""
    d = time.time() - ts
    if d < 60:
        return "just now"
    if d < 3600:
        return f"{int(d // 60)} min ago"
    if d < 86400:
        return f"{int(d // 3600)} h ago"
    return datetime.fromtimestamp(ts).strftime("%d %b %Y")


def error_hint(msg: str) -> str:
    low = msg.lower()
    return next((hint for needle, hint in HINTS if needle in low), "")


def short_input(name: str, inp: dict, app_dir: Path) -> str:
    """One-line description of a tool call, with the workspace prefix stripped from paths."""
    inp = inp or {}
    if name == "Bash":
        s = inp.get("command", "")
    elif name in ("Read", "Write"):
        s = inp.get("file_path", "")
    elif name == "Grep":
        s = (inp.get("pattern", "") + "   " + inp.get("path", "")).strip()
    elif name == "Glob":
        s = inp.get("pattern", "")
    else:
        s = json.dumps(inp)[:200]
    return s.replace(str(app_dir) + "/", "")


def samples() -> list[dict]:
    """The bundled answer-keyed sample apps. testapps/<fixture>/ is the decompiled app; its key is the
    sibling testapps/<fixture>.key.json, outside the folder the agent works in."""
    out = []
    for k in sorted(TESTAPPS.glob("*.key.json"), key=lambda k: k.name[:-len(".key.json")]):
        fixture = k.name[:-len(".key.json")]
        if (TESTAPPS / fixture / "apktool").is_dir():
            key = read_json(k)
            out.append({"fixture": fixture, "name": key.get("app", fixture), "label": key.get("label", fixture), "key": key})
    return out


def sample(fixture: str) -> dict | None:
    return next((s for s in samples() if s["fixture"] == fixture), None)


# ----------------------------------------------------------------------------- job model
class Job:
    def __init__(self, scan_id: str, name: str, kind: str, fixture: str | None = None):
        self.id = scan_id
        self.name = name
        self.kind = kind          # "upload" | "demo"
        self.fixture = fixture    # sample app folder under testapps/, for demo scans
        self.app_dir = SCANS / scan_id   # every scan works in its own folder; samples are copied in
        self.has_key = fixture is not None
        self.status = "queued"    # queued | running | done | error | cancelled (| interrupted, on disk)
        self.phase = "queued"
        self.events: list[dict] = []
        self.created = time.time()
        self.finished = None
        self.report: dict | None = None
        self.evdata: dict | None = None
        self.baseline_count = None
        self.cost = None
        self.task: asyncio.Task | None = None
        self.procs: list = []     # subprocesses to terminate on cancel
        self.dir.mkdir(parents=True, exist_ok=True)
        self.save_meta()

    @property
    def dir(self) -> Path:
        return SCANS / self.id

    def emit(self, phase: str, kind: str, **data):
        changed, self.phase = phase != self.phase, phase
        e = {"t": round(time.time() - self.created, 1), "phase": phase, "kind": kind, **data}
        self.events.append(e)
        with open(self.dir / "events.jsonl", "a", encoding="utf-8") as f:
            f.write(json.dumps(e) + "\n")
        if changed:  # keeps the home page's "current phase" fresh
            self.save_meta()

    def meta(self) -> dict:
        return {
            "id": self.id, "name": self.name, "kind": self.kind, "status": self.status,
            "phase": self.phase, "has_key": self.has_key, "fixture": self.fixture,
            "baseline_count": self.baseline_count,
            "cost": self.cost, "created": self.created,
            "duration": round(self.finished - self.created) if self.finished else None,
            "findings": len(self.report.get("findings", [])) if self.report else None,
            "sev": sev_counts(self.report) if self.report else None,
        }

    def save_meta(self):
        (self.dir / "meta.json").write_text(json.dumps(self.meta()), encoding="utf-8")


def new_job(name: str, kind: str, fixture: str | None = None) -> Job:
    return Job(uuid.uuid4().hex[:8], name, kind, fixture)


def launch(job: Job, apk_path: Path | None) -> RedirectResponse:
    JOBS[job.id] = job
    job.task = asyncio.create_task(run_job(job, apk_path))
    return RedirectResponse(f"/scan/{job.id}", status_code=303)


# ----------------------------------------------------------------------------- orchestration
async def run_job(job: Job, apk_path: Path | None):
    job.status = "running"
    job.save_meta()

    def tool_log(phase: str):
        """Echo a subprocess's output into the feed, capped so a chatty tool can't flood it."""
        n = 0

        def on_line(line: str):
            nonlocal n
            if not any(ch.isalnum() for ch in line):  # semgrep's box-drawing rules
                return
            n += 1
            if n <= LOG_CAP:
                job.emit(phase, "log", msg=line[:300])
            elif n == LOG_CAP + 1:
                job.emit(phase, "log", msg="… further tool output hidden")
        return on_line

    try:
        if job.kind == "upload":
            job.emit("decompile", "info", msg=f"Unpacking {job.name}…")
            await asyncio.to_thread(decompile.decompile, apk_path, job.app_dir, tool_log("decompile"), job.procs)
        else:
            job.emit("decompile", "status", msg="Loading the sample app")
            for part in ("jadx", "apktool"):  # a private copy: no answer key or old report within the agent's reach
                shutil.copytree(TESTAPPS / job.fixture / part, job.app_dir / part)

        src = decompile.app_source_dir(job.app_dir)
        total, in_scope = await asyncio.to_thread(
            lambda: (sum(1 for _ in (job.app_dir / "jadx").rglob("*.java")), sum(1 for _ in src.rglob("*.java"))))
        scope = src.relative_to(job.app_dir).as_posix()
        job.emit("decompile", "status",
                 msg=f"{total} source files recovered; {in_scope} belong to the app itself ({scope}/) and will be "
                     "reviewed. Bundled libraries are skipped.")

        coverage = await asyncio.to_thread(cov.detect, job.app_dir)
        (job.app_dir / "coverage.json").write_text(json.dumps(coverage, indent=2), encoding="utf-8")
        for c in coverage["caveats"]:
            job.emit("decompile", "status", msg="Coverage: " + c)

        job.emit("baseline", "info", msg="Running automated checks…")
        data = await asyncio.to_thread(run_baseline.run_semgrep, src, tool_log("baseline"), job.procs)
        (job.dir / "baseline.json").write_text(json.dumps(data), encoding="utf-8")
        job.baseline_count = len(data.get("results", []))
        job.emit("baseline", "status", msg=f"Automated checks flagged {job.baseline_count} places to review")

        job.emit("baseline", "info", msg="Scanning for hardcoded secrets…")
        secrets = await asyncio.to_thread(run_secrets.run_gitleaks, job.app_dir, tool_log("baseline"), job.procs)
        (job.app_dir / "secrets.json").write_text(json.dumps(secrets, indent=2), encoding="utf-8")
        job.emit("baseline", "status",
                 msg=f"Secrets scan flagged {len(secrets)} hardcoded secret(s) to confirm")

        job.emit("agent", "info", msg="AI analyst reading the code and confirming each issue…")

        def on_event(kind: str, d: dict):
            if kind == "text":
                if d.get("text", "").strip():
                    job.emit("agent", "text", text=d["text"])
            elif kind == "stage":
                job.emit("agent", "stage", text=d.get("text", ""))
            elif kind == "thinking":
                job.emit("agent", "thinking", text=d.get("text", ""))
            elif kind == "output":
                job.emit("agent", "output", text=d.get("text", ""), is_error=d.get("is_error"))
            elif kind == "tool":
                job.emit("agent", "tool", name=d["name"],
                         detail=short_input(d["name"], d.get("input"), job.app_dir))
            elif kind == "result":
                job.cost = d.get("cost")
                job.emit("agent", "result", cost=d.get("cost"), turns=d.get("turns"))

        report = await run_agent.analyze(job.app_dir, on_event=on_event)
        signing = await asyncio.to_thread(cert.analyze, job.app_dir)
        if signing:
            report.setdefault("findings", []).extend(signing)
            (job.app_dir / "report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
            job.emit("agent", "status", msg=f"Signing analysis added {plural(len(signing), 'finding')}")
        job.report = report

        key = sample(job.fixture)["key"] if job.fixture else None
        job.evdata = ev.evaluate(key or {"app": job.name, "vulnerabilities": []}, report, data)
        (job.dir / "eval.json").write_text(json.dumps(job.evdata, indent=2), encoding="utf-8")

        job.status = "done"
        job.finished = time.time()
        job.emit("done", "status",
                 msg=f"Report ready — {len(report.get('findings', []))} findings")
    except asyncio.CancelledError:
        job.status = "cancelled"
        job.emit(job.phase, "error", msg="Cancelled")
    except (Exception, SystemExit) as e:  # noqa: BLE001 - the pipeline raises SystemExit; never let it kill the server
        job.status = "error"
        job.emit(job.phase, "error", msg=f"{type(e).__name__}: {e}")
    job.finished = job.finished or time.time()
    job.save_meta()


# ----------------------------------------------------------------------------- data access
def view_of(scan_id: str) -> dict | None:
    d = scan_dir(scan_id)
    job = JOBS.get(scan_id)
    if job:
        return {**job.meta(), "report": client_report(job.report)}
    meta = read_json(d / "meta.json")
    if not meta:
        return None
    return {**meta, "report": client_report(read_json(d / "report.json"))}


def events_of(scan_id: str) -> list[dict]:
    job = JOBS.get(scan_id)
    if job:
        return job.events
    p = scan_dir(scan_id) / "events.jsonl"
    return [json.loads(ln) for ln in p.read_text(encoding="utf-8").splitlines() if ln.strip()] if p.is_file() else []


def list_scans() -> list[dict]:
    rows = []
    for m in SCANS.glob("*/meta.json"):
        meta = read_json(m)
        job = JOBS.get(meta.get("id"))
        rows.append(job.meta() if job else meta)
    return sorted(rows, key=lambda s: s.get("created") or 0, reverse=True)


def latest_reports() -> list:
    """(scan, report) for the newest finished scan of each app: the findings a client has right now."""
    seen, out = set(), []
    for s in list_scans():
        if s["status"] == "done" and s["name"] not in seen:
            seen.add(s["name"])
            rep = view_of(s["id"])["report"]
            if rep:
                out.append((s, rep))
    return out


def previous_scan(view: dict) -> dict | None:
    """The finished scan of the same app just before this one, with its report."""
    for s in list_scans():
        if s["status"] == "done" and s["name"] == view["name"] and s["created"] < view["created"]:
            older = view_of(s["id"])
            if older and older["report"]:
                return older
    return None


def similarity(a, b) -> float:
    return SequenceMatcher(None, str(a).lower(), str(b).lower()).ratio()


def retest(old: list, new: list) -> dict:
    """Pair each new finding with the old finding it continues; what is left over is resolved or new.
    shortcut: pairs by text similarity of evidence and title within the same file (threshold 0.5), which
    suits re-scans of one small app; upgrade to a code-location fingerprint if apps or reports get large."""
    pairs = sorted(((0.6 * similarity(o.get("evidence", ""), n.get("evidence", ""))
                     + 0.4 * similarity(o.get("title", ""), n.get("title", "")), i, j)
                    for i, o in enumerate(old) for j, n in enumerate(new)
                    if ev.basename(o.get("file", "")) == ev.basename(n.get("file", ""))), reverse=True)
    used_old, used_new = set(), set()
    for score, i, j in pairs:
        if score >= 0.5 and i not in used_old and j not in used_new:
            used_old.add(i)
            used_new.add(j)
    return {"still": [n for j, n in enumerate(new) if j in used_new],
            "new": [n for j, n in enumerate(new) if j not in used_new],
            "gone": [o for i, o in enumerate(old) if i not in used_old]}


def source_path(d: Path, rel: str) -> Path | None:
    """A finding's file inside a scan folder. `rel` comes from the URL, so the result must stay inside
    the decompiled code: never the scan's own meta, baseline or evaluation files."""
    root = d.resolve()
    for prefix in ("", "jadx/sources/", "apktool/", "jadx/"):
        p = (root / (prefix + str(rel))).resolve()
        if (p.is_relative_to(root / "jadx") or p.is_relative_to(root / "apktool")) and p.is_file():
            return p
    return None


def attack_surface(manifest: Path) -> dict | None:
    """What the manifest exposes: flags, permissions, and every component with how it can be reached."""
    try:
        root = ET.parse(manifest).getroot()
    except (OSError, ET.ParseError):
        return None
    app = root.find("application")
    if app is None:
        return None
    a = lambda el, k: el.get(ANDROID + k)  # noqa: E731
    comps = []
    for kind in ("activity", "activity-alias", "service", "receiver", "provider"):
        for el in app.findall(kind):
            filters = el.findall("intent-filter")
            exported = a(el, "exported")
            comps.append({
                "kind": kind.replace("-alias", ""), "name": (a(el, "name") or "").split(".")[-1],
                # no explicit flag: exported exactly when it has an intent filter (the pre-Android-12 rule)
                "exported": exported == "true" if exported is not None else bool(filters),
                "permission": (a(el, "permission") or a(el, "readPermission") or "").split(".")[-1],
                "links": [f"{a(d, 'scheme')}://{a(d, 'host') or '*'}" for f in filters for d in f.findall("data")
                          if a(d, "scheme")],
                "launcher": any(a(c, "name") == "android.intent.category.LAUNCHER"
                                for f in filters for c in f.findall("category")),
            })
    return {"package": root.get("package", ""),
            "flags": {k: a(app, k) for k in ("debuggable", "allowBackup", "usesCleartextTraffic")},
            "permissions": [(a(el, "name") or "").split(".")[-1] for el in root.findall("uses-permission")],
            "components": comps}


def benchmark_rows() -> list[dict]:
    """Each sample app with its newest finished scan and that scan's evaluation against the answer key."""
    scans = list_scans()
    out = []
    for smp in samples():
        s = next((s for s in scans if s["status"] == "done" and s.get("fixture") == smp["fixture"]), None)
        out.append({**smp, "scan": s, "eval": read_json(SCANS / s["id"] / "eval.json") if s else None})
    return out


def report_md(view: dict) -> str:
    """The report as Markdown, for pasting into a write-up."""
    rep, counts = view["report"], sev_counts(view["report"])
    out = [f"# Security report — {view['name']}", "",
           f"Static analysis, {datetime.fromtimestamp(view['created']).strftime('%d %b %Y %H:%M')}. "
           f"{len(rep.get('findings', []))} findings.", "",
           "| Severity | Count |", "|---|---|", *[f"| {s} | {counts[s]} |" for s in SEVS if counts[s]], ""]
    for f in sorted_findings(rep):
        loc = f"{f.get('file', '')}:{f['line']}" if f.get("line") else f.get("file", "")
        out += [f"## [{sev_of(f)}] {f.get('title', '')}", "",
                f"- **ID:** {f.get('id', '')}", f"- **MASVS:** {f.get('masvs_id', '')}", f"- **Location:** `{loc}`"]
        if f.get("cvss_score"):
            out.append(f"- **CVSS 4.0:** {f['cvss_score']} `{f.get('cvss_vector') or ''}`")
        if not f.get("confirmed", True):
            out.append("- **Unconfirmed** — not verified in code")
        out += ["", f.get("description", ""), ""]
        if f.get("evidence"):
            out += ["```", f["evidence"], "```", ""]
        out += [f"**Fix:** {f.get('recommendation', '')}", ""]
    return "\n".join(out)


# ----------------------------------------------------------------------------- HTML fragments
def icon(paths: str) -> str:
    return ("<svg viewBox='0 0 16 16' width=16 height=16 fill=none stroke=currentColor stroke-width=1.4 "
            f"stroke-linejoin=round aria-hidden=true>{paths}</svg>")


NAV = [("/", "Dashboard", "<rect x=2 y=2 width=5 height=5 rx=1 /><rect x=9 y=2 width=5 height=5 rx=1 />"
                          "<rect x=2 y=9 width=5 height=5 rx=1 /><rect x=9 y=9 width=5 height=5 rx=1 />"),
       ("/scans", "Scans", "<circle cx=8 cy=8 r=6 /><circle cx=8 cy=8 r=2 />"),
       ("/findings", "Findings", "<path d='M8 1.5l5 2v4c0 3.2-2.1 5.9-5 7-2.9-1.1-5-3.8-5-7v-4z'/>")]
BENCH_NAV = ("/benchmark", "Benchmark", "<path d='M2 14V9M6 14V5M10 14V8M14 14V2'/>")
NEW_SCAN_BTN = "<button class=btn type=button data-open=newscan>+ New scan</button>"


def is_research(request: Request) -> bool:
    """Research view adds what a client never sees: the benchmark against the scanner baseline."""
    return request.cookies.get("view") == "research"


def new_scan_dialog() -> str:
    opts = "".join(f"<option value='{esc(s['fixture'])}'>{esc(s['label'])}</option>" for s in samples())
    return (
        "<dialog id=newscan aria-labelledby=ns-title><div class=dhead><div><h2 id=ns-title>New scan</h2>"
        "<p class=muted>Upload the Android app to assess. Only upload apps you own or are authorised to test.</p></div>"
        "<button class=x type=button data-close aria-label=Close>&times;</button></div>"
        "<form id=upload action='/upload' method=post enctype='multipart/form-data'>"
        "<label class=drop id=drop for=apk><input class=sr type=file id=apk name=apk accept='.apk' required>"
        "<b>Drop an APK here</b> or click to choose one<span id=fileinfo class=muted></span></label>"
        "<label for=name>App name</label>"
        "<input type=text id=name name=name maxlength=40 placeholder='Taken from the file name if left empty'>"
        "<div class=dfoot><span id=upmsg role=status></span><progress id=prog max=100 value=0 hidden></progress>"
        "<button class='btn secondary' type=button data-close>Cancel</button>"
        "<button class=btn type=submit id=go>Start scan</button></div></form>"
        "<form class=sample method=post action='/demo'><label class=inline for=fixture>Or scan a sample app</label>"
        f"<select id=fixture name=fixture>{opts}</select>"
        "<button class='btn secondary' type=submit>Scan sample</button></form></dialog>")


LOGO = "<svg class=logo viewBox='0 0 32 32' aria-hidden=true><rect width='32' height='32' rx='7' fill='var(--primary)'/><path fill='var(--primary-ink)' d='M9 8h14v4H13v3h3v4h-3v5H9z'/><rect x='19' y='15' width='4' height='4' rx='1' fill='#e5484d'/></svg>"  # same shapes as static/logo.svg, coloured by the theme


def page(request: Request, title: str, body: str, attrs: str = "", status: int = 200, nav: str = "/scans",
         bare: bool = False) -> HTMLResponse:
    head = (
        "<!doctype html><html lang=en><head><meta charset=utf-8>"
        "<meta name=viewport content='width=device-width,initial-scale=1'>"
        f"<title>{esc(title)} · Felix</title>"
        f"<link rel=icon type='image/svg+xml' href='/static/logo.svg?v={VER}'>"
        f"<link rel=stylesheet href='/static/app.css?v={VER}'></head>")
    script = f"<script src='/static/app.js?v={VER}'></script></body></html>"
    if bare:  # the printable report: no navigation
        return HTMLResponse(f"{head}<body class=report {attrs}><main>{body}</main>{script}", status_code=status)
    research = is_research(request)
    links = "".join(
        f"<a href='{href}'{' aria-current=page' if href == nav else ''}>{icon(paths)}{label}</a>"
        for href, label, paths in NAV + ([BENCH_NAV] if research else []))
    toggle = (f"<a href='/view/{'client' if research else 'research'}'>"
              f"{'Research view on · switch to client' if research else 'Switch to research view'}</a>")
    return HTMLResponse(
        f"{head}<body {attrs}><aside class=side><a class=brand href='/'>{LOGO}"
        f"Felix</a><nav aria-label=Main><span class=navh>Workspace</span>{links}</nav>"
        f"<p class=sidefoot>Static analysis · OWASP MASVS<br>{toggle}</p></aside>"
        f"<main>{body}</main>{new_scan_dialog()}{script}", status_code=status)


def badge(status: str) -> str:
    return f"<span class='badge b-{esc(status)}'>{esc(status)}</span>"


def sev_bar(counts: dict | None, small: bool = False) -> str:
    total = sum((counts or {}).values())
    if not total:
        return ""
    label = ", ".join(f"{counts[s]} {s}" for s in SEVS if counts.get(s))
    segs = "".join(
        f"<span class='sev-{s}' style='flex:{counts[s]}'></span>"
        for s in SEVS if counts.get(s))
    return f"<div class='sevbar{' small' if small else ''}' role=img aria-label='{esc(label)}' title='{esc(label)}'>{segs}</div>"


def post_button(action: str, label: str, cls: str = "btn secondary", confirm: str = "", hidden: str = "") -> str:
    c = f" data-confirm='{esc(confirm)}'" if confirm else ""
    return (f"<form method=post action='{esc(action)}'{c}>{hidden}"
            f"<button class='{cls}' type=submit>{esc(label)}</button></form>")


def plural(n: int, word: str) -> str:
    return f"{n} {word}{'' if n == 1 else 's'}"


def tiles(items: list) -> str:
    """Key figures as one unboxed row; the first is the one the page is about."""
    return "<dl class=figs>" + "".join(f"<div><dt>{esc(label)}</dt><dd>{n}</dd></div>" for n, label in items) + "</dl>"


def table(tid: str, heads: list, rows: str, empty: str) -> str:
    return (f"<div class=tbl id='{tid}'><table><thead><tr>" + "".join(f"<th>{h}</th>" for h in heads)
            + "</tr></thead><tbody>"
            + (rows or f"<tr><td colspan={len(heads)} class=muted>{empty}</td></tr>") + "</tbody></table></div>")


def scans_table(scans: list) -> str:
    labels = {s["fixture"]: s["label"] for s in samples()}
    return table("scans", ["App", "Status", "Started", "Duration", "Findings", "<span class=sr>Actions</span>"],
                 "".join(scan_row(s, labels) for s in scans), "No scans yet. Start one with New scan.")


def scan_row(s: dict, labels: dict) -> str:
    live = s["status"] in ACTIVE
    phase = dict(PHASES).get(s.get("phase"), "") if live else ""
    fc = s.get("findings")
    acts = "" if live else (post_button(f"/scan/{s['id']}/rerun", "Rescan", "link")
                            + post_button(f"/scan/{s['id']}/delete", "Delete", "link danger",
                                          f"Delete the scan of {s['name']}? This removes its report."))
    return (
        f"<tr{' data-live' if live else ''}>"
        f"<td><a href='/scan/{esc(s['id'])}'><b>{esc(s['name'])}</b></a> "
        f"<span class=muted>{esc(labels.get(s.get('fixture'), ''))}</span></td>"
        f"<td>{badge(s['status'])} <span class=muted>{esc(phase)}</span></td>"
        f"<td>{esc(ago(s.get('created')))}</td><td>{esc(fmt_dur(s.get('duration')))}</td>"
        f"<td>{'' if fc is None else fc}{sev_bar(s.get('sev'), small=True)}</td>"
        f"<td class=acts>{acts}</td></tr>")


def finding_id(i: int, f: dict) -> str:
    return re.sub(r"[^\w-]", "", str(f.get("id") or "")) or f"finding-{i}"


def area(f: dict) -> str:
    fam = ev.family(f.get("masvs_id", "")).upper()
    return AREAS.get(fam, fam or "Other")


def location(f: dict, short: bool = False) -> str:
    file = str(f.get("file", ""))
    file = re.split(r"[\\/]", file)[-1] if short else file
    return file + (f":{f['line']}" if f.get("line") else "")


def source_url(sid: str, f: dict) -> str:
    """Link to the finding's line in the code viewer, or '' when the scan keeps no such file."""
    file = str(f.get("file", ""))
    if not source_path(SCANS / sid, file):
        return ""
    line = f.get("line") if isinstance(f.get("line"), int) else None
    return f"/scan/{sid}/source?file={quote(file)}" + (f"&line={line}#L{line}" if line else "")


def pill(sev: str, text: str = "") -> str:
    return f"<span class='sev sev-{sev}'>{esc(text or sev)}</span>"


def finding_rows(pairs: list) -> list:
    """One table row per finding of the given (scan, report) pairs, most severe first."""
    rows = []
    for s, rep in pairs:
        for i, f in enumerate(sorted_findings(rep), 1):
            rows.append((SEVS.index(sev_of(f)),
                         f"<tr><td>{pill(sev_of(f))}</td>"
                         f"<td><a href='/scan/{esc(s['id'])}#{finding_id(i, f)}'>{esc(f.get('title', ''))}</a></td>"
                         f"<td>{esc(s['name'])}</td><td>{esc(area(f))}</td>"
                         f"<td><code>{esc(location(f, short=True))}</code></td></tr>"))
    return [r for _, r in sorted(rows, key=lambda p: p[0])]


FINDING_HEADS = ["Severity", "Finding", "App", "Area", "Location"]


def finding_body(f: dict, src: str = "") -> str:
    view_code = f" <a class=link href='{src}'>View in code &rarr;</a>" if src else ""
    evid = (f"<h4>Evidence{view_code}</h4><div class=evi><button class=copy type=button>Copy</button>"
            f"<pre>{esc(f['evidence'])}</pre></div>" if f.get("evidence") else "")
    extra = ""
    if f.get("cvss_vector"):
        extra += f"<p class=muted>CVSS 4.0 vector: <code>{esc(f['cvss_vector'])}</code></p>"
    if f.get("mastg_test"):
        extra += f"<p class=muted>MASTG test: <code>{esc(f['mastg_test'])}</code></p>"
    return (f"<h4>What we found</h4><p>{esc(f.get('description', ''))}</p>{evid}"
            f"<h4>How to fix it</h4><p>{esc(f.get('recommendation', ''))}</p>{extra}")


def finding_head(f: dict) -> str:
    cvss = f" · CVSS {esc(f['cvss_score'])}" if f.get("cvss_score") else ""
    unconf = "" if f.get("confirmed", True) else " <span class=miss>unconfirmed</span>"
    return (f"{pill(sev_of(f))} <b>{esc(f.get('title', ''))}</b> "
            f"<span class=muted>{esc(f.get('masvs_id', ''))}{cvss}</span>{unconf}")


def finding_card(i: int, f: dict, sid: str = "") -> str:
    fid = finding_id(i, f)
    base = re.split(r"[\\/]", str(f.get("file", "")))[-1] or "Unknown file"
    ask = ("<div class=ask><h4>Ask the analyst</h4><div class=askrow>"
           "<button class=chip type=button data-q='Explain the risk of this finding in plain language.'>Explain the risk</button>"
           "<button class=chip type=button data-q='Show the corrected code for this finding.'>Show the fix</button>"
           "<input type=text maxlength=400 placeholder='Ask about this finding…' aria-label='Question about this finding'>"
           "<button class='btn secondary' type=button data-send>Ask</button></div>"
           "<div class=answer role=status hidden></div></div>") if sid else ""
    return (
        f"<details class='finding' id='{fid}' data-sev='{sev_of(f)}' "
        f"data-masvs='{esc(area(f))}' data-file='{esc(base)}'>"
        f"<summary>{finding_head(f)}<code class=loc>{esc(location(f))}</code></summary>"
        f"<div class=fbody>{finding_body(f, source_url(sid, f) if sid else '')}{ask}</div></details>")


def triage_html(view: dict) -> str:
    """Automated alerts in, findings out: what the AI review confirmed, rejected, and found on its own."""
    rep = view["report"]
    if "dismissed" not in rep or view.get("baseline_count") is None:
        return ""  # reports written before the agent recorded its triage
    findings, dismissed = rep.get("findings", []), rep.get("dismissed") or []
    own = sum(1 for f in findings if f.get("source") == "agent")
    rows = "".join(
        f"<tr><td><code>{esc(location(d, short=True))}</code></td><td>{esc(str(d.get('rule', '')).split('.')[-1])}</td>"
        f"<td>{esc(d.get('reason', ''))}</td></tr>" for d in dismissed)
    why = (f"<details class=more><summary>Why {plural(len(dismissed), 'alert')} "
           f"{'was' if len(dismissed) == 1 else 'were'} dismissed</summary>"
           + table("dismissed", ["Location", "Check", "Reason"], rows, "") + "</details>") if dismissed else ""
    line = lambda n, text, cls="": f"<tr{cls}><td class=num>{n}</td><td>{text}</td></tr>"  # noqa: E731
    return ("<h3>How the findings were established</h3><table class=ledger>"
            + line(view["baseline_count"], "alerts raised by automated checks")
            + line(len(dismissed), "of those dismissed on review as false alarms or duplicates", " class=sub")
            + line(len(findings) - own, "findings confirmed from the remaining alerts")
            + line(own, "findings from reading the code, where no check raised an alert")
            + line(len(findings), "findings reported", " class=total")
            + f"</table>{why}")


def areas_table(findings: list) -> str:
    by_area: dict = {}
    for f in findings:  # sorted most severe first, so the first one seen per area is its worst
        row = by_area.setdefault(area(f), [sev_of(f), 0])
        row[1] += 1
    rows = "".join(f"<tr><td>{esc(a)}</td><td>{n}</td><td>{pill(w)}</td></tr>" for a, (w, n) in by_area.items())
    return table("areas", ["Area", "Findings", "Highest severity"], rows, "")


def summary_text(view: dict, findings: list, counts: dict) -> str:
    worst = sev_of(findings[0])
    parts = ", ".join(f"{counts[s]} {s.lower()}" for s in SEVS if counts[s])
    return (f"<p>The assessment of <b>{esc(view['name'])}</b> found <b>{plural(len(findings), 'security issue')}</b> "
            f"({parts}). Overall risk is rated {pill(worst, RISK[worst])}, the severity of the most serious issue. "
            "Every finding was confirmed against the app's code and comes with the evidence and a fix.</p>")


def overview_panel(view: dict, progress: str) -> str:
    rep = view["report"]
    findings, counts = sorted_findings(rep), sev_counts(rep)
    caveats = (read_json(scan_dir(view["id"]) / "coverage.json") or {}).get("caveats", [])
    banner = (f"<div class=covwarn><b>Coverage note.</b><ul class=plain>"
              + "".join(f"<li>{esc(c)}</li>" for c in caveats) + "</ul></div>") if caveats else ""
    if not findings:
        return banner + "<p class=lead>No security issues were found in this app.</p>" + triage_html(view) + progress
    areas, triage = "<h3>Findings by area</h3>" + areas_table(findings), triage_html(view)
    return (banner + f"<div class=lead>{summary_text(view, findings, counts)}</div>"
            + tiles([(len(findings), "Findings"), (counts["Critical"], "Critical"), (counts["High"], "High"),
                     (counts["Medium"], "Medium"), (esc(fmt_dur(view.get("duration")) or "–"), "Scan time")])
            + sev_bar(counts)
            + (f"<div class=cols><div>{areas}</div><aside>{triage}</aside></div>" if triage else areas) + progress)


def findings_panel(view: dict) -> str:
    findings, counts = sorted_findings(view["report"]), sev_counts(view["report"])
    if not findings:
        return "<p class=muted>No security issues were found.</p>"
    chips = f"<button class='chip on' type=button data-sev=all>All {len(findings)}</button>" + "".join(
        f"<button class=chip type=button data-sev='{s}'><span class='dot sev-{s}'></span>{s} {counts[s]}</button>"
        for s in SEVS if counts[s])
    toolbar = (
        f"<div class=toolbar><div class=chips role=group aria-label='Filter by severity'>{chips}</div>"
        "<input type=search id=q placeholder='Search findings…' aria-label='Search findings'>"
        "<label class=inline>Group by <select id=groupby><option value=sev>Severity</option>"
        "<option value=masvs>Area</option><option value=file>File</option></select></label>"
        "<button class=link type=button id=expand>Expand all</button></div>")
    cards = "".join(finding_card(i, f, view["id"]) for i, f in enumerate(findings, 1))
    return toolbar + f"<div id=findings>{cards}</div><p id=nofind class=muted hidden>No findings match the filter.</p>"


def chains_panel(view: dict) -> str:
    """Attack chains: separate findings the agent linked into one end-to-end exploit path —
    what a scanner reporting findings in isolation cannot show."""
    rep = view["report"]
    chains = rep.get("chains") or []
    if not chains:
        return ""
    by_id = {finding_id(i, f): f for i, f in enumerate(sorted_findings(rep), 1)}
    cards = ""
    for c in chains:
        steps = "".join(f"<li>{esc(s)}</li>" for s in c.get("steps", []))
        links = ""
        for fid in c.get("findings", []):
            key = re.sub(r"[^\w-]", "", str(fid))
            title = by_id.get(key, {}).get("title", fid)
            links += f"<a href='#{esc(key)}'>{esc(title)}</a> "
        attacker = (f"<p class=muted><b>Attacker needs:</b> {esc(c['attacker'])}</p>"
                    if c.get("attacker") else "")
        cards += (f"<div class=card><h3>{pill(c.get('severity', 'Info'))} {esc(c.get('title', ''))}</h3>"
                  + attacker + f"<ol class=path>{steps}</ol><p><b>Impact:</b> {esc(c.get('impact', ''))}</p>"
                  + (f"<p class=muted>Findings in this chain: {links}</p>" if links else "") + "</div>")
    return ("<p class=muted>Individual weaknesses an attacker combines into one path, from entry "
            "point to impact. A scanner finds the parts; linking them is the analyst's work.</p>" + cards)


def surface_panel(d: Path, findings: list) -> str:
    s = attack_surface(d / "apktool" / "AndroidManifest.xml")
    if not s:
        return ""
    tag = lambda text, cls="": f"<span class='tag {cls}'>{esc(text)}</span>"  # noqa: E731

    def node(c: dict) -> str:
        hits = sum(1 for f in findings if c["name"] and c["name"] in
                   " ".join(str(f.get(k, "")) for k in ("title", "description", "evidence", "file")))
        tags = tag("launcher") if c["launcher"] else ""
        if c["exported"] and c["permission"]:
            tags += tag(f"needs permission {c['permission']}")
        elif c["exported"] and not c["launcher"]:
            tags += tag("open to other apps", "warn")
        tags += "".join(tag(f"deep link {link}") for link in c["links"])
        tags += tag(plural(hits, "finding"), "bad") if hits else ""
        return f"<li><span class=kind>{esc(c['kind'])}</span> <b>{esc(c['name'])}</b> {tags}</li>"

    comps = s["components"]
    entry, internal = [c for c in comps if c["exported"]], [c for c in comps if not c["exported"]]
    is_open = [c for c in entry if not c["permission"] and not c["launcher"]]
    flags = "".join(tag(label, "warn") for key, label in (
        ("debuggable", "debuggable"), ("allowBackup", "backup allowed"), ("usesCleartextTraffic", "cleartext traffic allowed"))
        if s["flags"].get(key) == "true")
    sensitive = [p for p in s["permissions"] if p in SENSITIVE_PERMS]
    perms = "".join(f"<li>{esc(p)} {tag('sensitive', 'warn') if p in SENSITIVE_PERMS else ''}</li>" for p in s["permissions"])
    group = lambda title, items: (f"<li><span class=grp>{title}</span><ul>{items or '<li class=muted>None</li>'}</ul></li>")  # noqa: E731
    return ("<p class=muted>Read from the app's manifest: everything another app, a web link or the system can reach.</p>"
            + tiles([(len(entry), "Entry points"), (len(is_open), "Open to other apps"),
                     (sum(len(c["links"]) for c in comps), "Deep links"), (len(sensitive), "Sensitive permissions")])
            + f"<div class=card><ul class=tree><li><b>{esc(s['package'])}</b> {flags}<ul>"
            + group(f"Entry points ({len(entry)})", "".join(node(c) for c in entry))
            + group(f"Internal components ({len(internal)})", "".join(node(c) for c in internal))
            + group(f"Permissions requested ({len(s['permissions'])})", perms)
            + "</ul></li></ul></div>")


def coverage_panel(findings: list) -> str:
    by: dict = {}
    for f in findings:  # most severe first
        by.setdefault(str(f.get("masvs_id", "")).upper(), []).append(f)
    known = {f"{fam}-{n}" for fam, controls in MASVS.items() for n, _ in controls}
    rows = ""
    for fam, controls in MASVS.items():
        stray = sum(len(v) for k, v in by.items() if k not in known and ev.family(k).upper() == fam)
        extra = f" <span class=muted>(+{stray} not tied to one control)</span>" if stray else ""
        rows += f"<tr class=grp><th colspan=3>{esc(AREAS[fam])}{extra}</th></tr>"
        for n, title in controls:
            cid, hits = f"{fam}-{n}", by.get(f"{fam}-{n}", [])
            if hits:
                state = pill(sev_of(hits[0]), plural(len(hits), "finding"))
            elif cid in ASSESSED:
                state = "<span class=found>No issue found</span>"
            else:
                state = "<span class=muted>Not assessed</span>"
            rows += f"<tr><td><code>{cid}</code></td><td>{esc(title)}</td><td>{state}</td></tr>"
    hit = len(known & set(by))
    return (f"<p class=muted>{len(ASSESSED | (known & set(by)))} of {len(known)} OWASP MASVS controls are covered by "
            f"this static assessment; {hit} have findings. The others need dynamic testing, the backend, or a "
            "privacy review, and are marked not assessed.</p>"
            + table("masvs", ["Control", "Requirement", "Result"], rows, ""))


def retest_panel(view: dict, prev: dict) -> str:
    new = sorted_findings(view["report"])
    r = retest(sorted_findings(prev["report"]), new)
    ids = {id(f): finding_id(i, f) for i, f in enumerate(new, 1)}

    def rows(items: list, link: bool) -> str:
        out = ""
        for f in items:
            title = esc(f.get("title", ""))
            title = f"<a href='#{ids[id(f)]}'>{title}</a>" if link else title
            out += f"<tr><td>{pill(sev_of(f))}</td><td>{title}</td><td><code>{esc(location(f, short=True))}</code></td></tr>"
        return out

    when = datetime.fromtimestamp(prev["created"]).strftime("%d %b %Y, %H:%M")
    heads = ["Severity", "Finding", "Location"]
    return (f"<p class=muted>Compared with the <a href='/scan/{prev['id']}'>previous scan of {esc(view['name'])}</a> "
            f"({when}). Findings are paired by file and by how similar their evidence is, so an issue that was "
            "described very differently in the two scans can appear as both new and no longer detected.</p>"
            + tiles([(len(r["gone"]), "No longer detected"), (len(r["still"]), "Still present"), (len(r["new"]), "New")])
            + "<h3>No longer detected</h3>" + table("rt-gone", heads, rows(r["gone"], False), "Nothing was resolved.")
            + "<h3>Still present</h3>" + table("rt-still", heads, rows(r["still"], True), "Nothing carried over.")
            + "<h3>New in this scan</h3>" + table("rt-new", heads, rows(r["new"], True), "Nothing new."))


def compare_table(evd: dict) -> str:
    mark = lambda ok: "<span class=found>✓ found</span>" if ok else "<span class=miss>✕ missed</span>"  # noqa: E731
    rows = "".join(
        f"<tr><td>{esc(r['id'])}</td><td>{esc(r['masvs'])}</td><td>{esc(r['file'])}</td>"
        f"<td>{esc(r['severity'])}</td><td>{mark(r['agent'])}</td><td>{mark(r['baseline'])}</td></tr>"
        for r in evd["rows"])
    extra = ""
    if evd.get("extra_findings"):
        extra = ("<p class=muted>Agent findings that match no planted vulnerability (a real issue nobody planted, "
                 "or a false positive):</p><ul>" + "".join(
                     f"<li>[{esc(e.get('severity'))}] {esc(e.get('title'))} <span class=muted>{esc(e.get('masvs_id'))} · "
                     f"{esc(ev.basename(e.get('file') or ''))}</span></li>" for e in evd["extra_findings"]) + "</ul>")
    return table("cmp-" + re.sub(r"\W", "", evd.get("app", "")), ["Planted vulnerability", "MASVS", "File", "Severity",
                                                                  "Agent", "Semgrep"], rows, "") + extra


# ----------------------------------------------------------------------------- pages
@app.get("/view/{mode}")
def set_view(mode: str, request: Request):
    back = urlparse(request.headers.get("referer", "")).path
    if not back.startswith("/") or back.startswith("//") or (back == "/benchmark" and mode != "research"):
        back = "/"
    resp = RedirectResponse(back, status_code=303)
    resp.set_cookie("view", "research" if mode == "research" else "client", samesite="lax")
    return resp


@app.get("/", response_class=HTMLResponse)
def dashboard(request: Request):
    scans, latest = list_scans(), latest_reports()
    counts = dict.fromkeys(SEVS, 0)
    for _, rep in latest:
        for sev, n in sev_counts(rep).items():
            counts[sev] += n
    body = (
        f"<div class=pagehead><div><h1>Dashboard</h1><p class=muted>From the latest scan of each app.</p></div>"
        f"{NEW_SCAN_BTN}</div>"
        + tiles([(sum(counts.values()), "Open findings"), (counts["Critical"], "Critical"), (counts["High"], "High"),
                 (counts["Medium"], "Medium"), (len(latest), "Apps assessed")])
        + sev_bar(counts)
        + "<h2>Recent scans</h2>" + scans_table(scans[:5])
        + "<h2>Most severe findings</h2>"
        + table("top", FINDING_HEADS, "".join(finding_rows(latest)[:6]), "Findings appear here after the first scan."))
    return page(request, "Dashboard", body, nav="/")


@app.get("/scans", response_class=HTMLResponse)
def scans_page(request: Request):
    body = (f"<div class=pagehead><div><h1>Scans</h1></div>"
            f"{NEW_SCAN_BTN}</div>"
            "<input type=search class=filter data-filter=scans placeholder='Search scans…' aria-label='Search scans'>"
            + scans_table(list_scans()))
    return page(request, "Scans", body)


@app.get("/findings", response_class=HTMLResponse)
def findings_page(request: Request):
    rows = finding_rows(latest_reports())
    body = ("<div class=pagehead><div><h1>Findings</h1><p class=muted>From the latest scan of each app, most severe "
            "first.</p></div></div>"
            "<input type=search class=filter data-filter=allfindings placeholder='Search findings…' aria-label='Search findings'>"
            + table("allfindings", FINDING_HEADS, "".join(rows), "No findings yet."))
    return page(request, "Findings", body, nav="/findings")


@app.get("/benchmark", response_class=HTMLResponse)
def benchmark_page(request: Request):
    if not is_research(request):
        return RedirectResponse("/", status_code=303)
    rows = benchmark_rows()
    done = [r for r in rows if r["eval"]]
    planted = sum(r["eval"]["total_planted"] for r in done)
    agent = sum(r["eval"]["agent"]["detected"] for r in done)
    base = sum(r["eval"]["baseline"]["detected"] for r in done)
    pct = lambda n, d: f"{round(100 * n / d)}%" if d else "–"  # noqa: E731

    def bar(who: str, cls: str, found: int, total: int) -> str:
        width = round(100 * found / total) if total else 0
        return (f"<div class=barrow title='{who}: found {found} of {total} planted vulnerabilities ({width}%)'>"
                f"<span class=barlbl>{who}</span><span class=track><span class='fill {cls}' style='width:{width}%'>"
                f"</span></span><span class=barval>{found}/{total} · {width}%</span></div>")

    chart, summary, detail = "", "", ""
    for r in rows:
        e, s = r["eval"], r["scan"]
        if not e:
            scan = post_button("/demo", "Scan it now", "link", hidden=f"<input type=hidden name=fixture value='{esc(r['fixture'])}'>")
            summary += f"<tr><td>{esc(r['label'])}</td><td colspan=7 class=muted>Not scanned yet. {scan}</td></tr>"
            continue
        a, b, total = e["agent"], e["baseline"], e["total_planted"]
        chart += (f"<div class=bargroup><div class=barname>{esc(r['label'])}</div>"
                  + bar("Agent", "s1", a["detected"], total) + bar("Semgrep", "s2", b["detected"], total) + "</div>")
        summary += (f"<tr><td><a href='/scan/{s['id']}'>{esc(r['label'])}</a></td><td>{total}</td>"
                    f"<td>{a['detected']} ({pct(a['detected'], total)})</td><td>{b['detected']} ({pct(b['detected'], total)})</td>"
                    f"<td>{a['findings_reported']}</td><td>{a['extra_findings']}</td><td>{b['findings_reported']}</td>"
                    f"<td>{esc(fmt_dur(s.get('duration')))}{(' · $%.2f' % s['cost']) if s.get('cost') else ''}</td></tr>")
        detail += f"<details class=more><summary>{esc(r['label'])}: every planted vulnerability</summary>{compare_table(e)}</details>"
    body = (
        "<div class=pagehead><div><h1>Benchmark</h1><p class=muted>Research view. The agent against the Semgrep "
        "baseline, on sample apps whose vulnerabilities we planted and recorded in an answer key.</p></div></div>"
        + tiles([(f"{len(done)}/{len(rows)}", "Sample apps scanned"), (planted, "Planted vulnerabilities"),
                 (pct(agent, planted), "Agent recall"), (pct(base, planted), "Semgrep recall"),
                 (sum(r["eval"]["agent"]["extra_findings"] for r in done), "Agent findings not in a key")])
        + "<h2>Recall by app</h2><div class=chart>"
          "<p class=muted>Share of planted vulnerabilities each tool found.</p>"
          "<div class=legend><span><i class='sw s1'></i>Agent</span><span><i class='sw s2'></i>Semgrep baseline</span></div>"
        + (chart or "<p class=muted>Scan a sample app to see results.</p>") + "</div>"
        + "<h2>Results</h2>"
        + table("bench", ["Sample app", "Planted", "Agent found", "Semgrep found", "Agent findings", "Not in key",
                          "Semgrep alerts", "Agent run"], summary, "No sample apps found in testapps/.")
        + detail
        + "<h2>How this is measured</h2><div class=prose><ul class=plain>"
          "<li>Each sample app is our own code with known vulnerabilities and no hint comments. Its answer key is kept "
          "outside the folder the agent works in.</li>"
          "<li>An agent finding counts for a planted vulnerability when it cites the same file and the same MASVS "
          "category. A Semgrep alert counts when it is in the same file and its rule mentions a matching keyword, "
          "which is generous to Semgrep. The agent is scored strictly: one finding that covers two planted "
          "vulnerabilities, or cites a different file for one, counts as a miss.</li>"
          "<li>“Not in key” are agent findings that match no planted vulnerability: either a real issue we did not "
          "plant, or a false positive. VulnBank 1.1 is the patched build, so it tests whether fixed code still gets reported.</li>"
          "<li>Limits: the apps are small, each result is one run, and language-model runs vary from run to run.</li>"
          "</ul></div>")
    return page(request, "Benchmark", body, nav="/benchmark")


@app.post("/upload")
async def upload(apk: UploadFile = File(...), name: str = Form("")):
    fname = apk.filename or ""
    head = await apk.read(4)
    await apk.seek(0)
    if not fname.lower().endswith(".apk") or head != b"PK\x03\x04":
        raise HTTPException(400, "That file is not an APK. Choose a .apk file.")
    job = new_job(clean_name(name or Path(fname).stem), "upload")
    apk_path = job.dir / "app.apk"
    with open(apk_path, "wb") as f:
        shutil.copyfileobj(apk.file, f)
    return launch(job, apk_path)


@app.post("/demo")
async def demo(fixture: str = Form("vulnbank")):
    smp = sample(fixture)
    if not smp:
        raise HTTPException(404, "Unknown sample app")
    return launch(new_job(smp["name"], "demo", fixture), None)


@app.post("/scan/{scan_id}/rerun")
async def rerun(scan_id: str):
    view = view_of(scan_id)
    if not view:
        raise HTTPException(404, "Unknown scan")
    if view["kind"] == "demo":
        return await demo(view.get("fixture") or view["name"])
    old_apk = scan_dir(scan_id) / "app.apk"
    if not old_apk.is_file():
        raise HTTPException(409, "The original APK is no longer stored for this scan.")
    job = new_job(view["name"], "upload")
    shutil.copy(old_apk, job.dir / "app.apk")
    return launch(job, job.dir / "app.apk")


@app.post("/scan/{scan_id}/cancel")
async def cancel(scan_id: str):
    job = JOBS.get(scan_id)
    if job and job.status in ACTIVE:
        for p in job.procs:
            if p.poll() is None:
                p.terminate()
        job.task.cancel()
    return RedirectResponse(f"/scan/{scan_id}", status_code=303)


@app.post("/scan/{scan_id}/delete")
async def delete(scan_id: str):
    d = scan_dir(scan_id)
    job = JOBS.get(scan_id)
    if job and job.status in ACTIVE:
        raise HTTPException(409, "Cancel the scan before deleting it.")
    JOBS.pop(scan_id, None)
    if (d / "meta.json").is_file():
        shutil.rmtree(d)
    return RedirectResponse("/scans", status_code=303)


@app.get("/scan/{scan_id}/report.json")
def export_json(scan_id: str):
    view = view_of(scan_id)
    if not view or not view["report"]:
        raise HTTPException(404, "No report for this scan")
    return Response(json.dumps(view["report"], indent=2), media_type="application/json",
                    headers={"Content-Disposition": f"attachment; filename={clean_name(view['name'])}-report.json"})


@app.get("/scan/{scan_id}/report.md")
def export_md(scan_id: str):
    view = view_of(scan_id)
    if not view or not view["report"]:
        raise HTTPException(404, "No report for this scan")
    return Response(report_md(view), media_type="text/markdown; charset=utf-8",
                    headers={"Content-Disposition": f"attachment; filename={clean_name(view['name'])}-report.md"})


def report_sarif(view: dict) -> str:
    """The report as SARIF 2.1.0, so findings load into GitHub code scanning or any SARIF viewer."""
    rep = view["report"]
    level = {"Critical": "error", "High": "error", "Medium": "warning", "Low": "note", "Info": "note"}
    rules, results, seen = [], [], set()
    for i, f in enumerate(sorted_findings(rep)):
        rid = finding_id(i, f)
        if rid not in seen:
            seen.add(rid)
            rules.append({"id": rid, "name": f.get("title") or rid,
                          "shortDescription": {"text": f.get("title") or rid},
                          "properties": {"masvs": f.get("masvs_id", ""),
                                         "security-severity": str(f.get("cvss_score") or "")}})
        locations = []
        if f.get("file"):
            phys = {"artifactLocation": {"uri": str(f["file"])}}
            if isinstance(f.get("line"), int) and f["line"] > 0:
                phys["region"] = {"startLine": f["line"]}
            locations = [{"physicalLocation": phys}]
        results.append({"ruleId": rid, "level": level.get(sev_of(f), "warning"),
                        "message": {"text": f.get("description") or f.get("title") or rid},
                        "locations": locations,
                        "properties": {"severity": sev_of(f), "cvss_score": str(f.get("cvss_score") or ""),
                                       "masvs": f.get("masvs_id", ""), "source": f.get("source", "")}})
    return json.dumps({"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
                       "runs": [{"tool": {"driver": {"name": "Felix",
                                 "informationUri": "https://github.com/thegr1ffyn/is864-project",
                                 "rules": rules}}, "results": results}]}, indent=2)


@app.get("/scan/{scan_id}/report.sarif")
def export_sarif(scan_id: str):
    view = view_of(scan_id)
    if not view or not view["report"]:
        raise HTTPException(404, "No report for this scan")
    return Response(report_sarif(view), media_type="application/json",
                    headers={"Content-Disposition": f"attachment; filename={clean_name(view['name'])}.sarif"})


@app.get("/scan/{scan_id}/source", response_class=HTMLResponse)
def source_page(request: Request, scan_id: str, file: str, line: int = 0):
    view = view_of(scan_id)
    p = source_path(scan_dir(scan_id), file) if view else None
    if not p or p.stat().st_size > SOURCE_MAX:
        return page(request, "Not found", f"<div class=card>That file is not available. "
                    f"<a href='/scan/{esc(scan_id)}'>Back to the scan</a></div>", status=404)
    notes: dict = {}
    for i, f in enumerate(sorted_findings(view["report"] or {}), 1):
        if f.get("file") == file and isinstance(f.get("line"), int):
            notes.setdefault(f["line"], []).append((i, f))
    rows = ""
    for n, text in enumerate(p.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
        marks = "".join(f"<a class=note href='/scan/{scan_id}#{finding_id(i, f)}'>{pill(sev_of(f))} {esc(f.get('title', ''))}</a>"
                        for i, f in notes.get(n, []))
        rows += (f"<li id='L{n}'{' class=hit' if marks else ''}{' aria-current=true' if n == line else ''}>"
                 f"<code>{esc(text) or ' '}</code>{marks}</li>")
    body = (f"<div class=pagehead><div><h1><a class=back href='/scan/{scan_id}#findings' aria-label='Back to findings'>&larr;</a> "
            f"{esc(re.split(r'[\\/]', file)[-1])}</h1><p class=muted>{esc(view['name'])} · <code>{esc(file)}</code> · "
            f"{plural(len(notes), 'line')} with findings</p></div></div><div class='card scroll'><ol class=src>{rows}</ol></div>")
    return page(request, file, body)


def report_finding(i: int, f: dict) -> str:
    fid = esc(f.get("id") or f"F-{i:02d}")
    score = esc(f["cvss_score"]) if f.get("cvss_score") else "–"
    vector = f"<tr><th>CVSS vector</th><td colspan=3><code>{esc(f['cvss_vector'])}</code></td></tr>" if f.get("cvss_vector") else ""
    mastg = f"<tr><th>MASTG test</th><td colspan=3>{esc(f['mastg_test'])}</td></tr>" if f.get("mastg_test") else ""
    evidence = f"<h4>Evidence</h4><pre>{esc(f['evidence'])}</pre>" if f.get("evidence") else ""
    return (f"<article class=rfinding id='r-{finding_id(i, f)}'><div class=rhead><h3><span class=fid>{fid}</span> "
            f"{esc(f.get('title', ''))}</h3><table class=fmeta>"
            f"<tr><th>Severity</th><td>{pill(sev_of(f))}</td><th>CVSS 4.0 score</th><td>{score}</td></tr>"
            f"<tr><th>MASVS control</th><td>{esc(f.get('masvs_id', '–'))}</td><th>Location</th>"
            f"<td><code>{esc(location(f))}</code></td></tr>{vector}{mastg}</table></div>"
            f"<h4>Description</h4><p>{esc(f.get('description', ''))}</p>{evidence}"
            f"<h4>Recommendation</h4><p>{esc(f.get('recommendation', ''))}</p></article>")


def report_chains(rep: dict, findings: list) -> str:
    """Attack chains, styled for the printed report — the exploit narratives a scanner can't produce."""
    chains = rep.get("chains") or []
    if not chains:
        return "<p>No multi-step attack chains were identified; each finding stands on its own.</p>"
    by_id = {finding_id(i, f): f for i, f in enumerate(findings, 1)}
    out = ("<p>Separate weaknesses an attacker combines into one path, from entry point to impact. "
           "A scanner finds the parts in isolation; linking them into an exploit is the analyst's work.</p>")
    for c in chains:
        steps = "".join(f"<li>{esc(s)}</li>" for s in c.get("steps", []))
        links = ""
        for fid in c.get("findings", []):
            key = re.sub(r"[^\w-]", "", str(fid))
            links += f"<a href='#r-{esc(key)}'>{esc(by_id.get(key, {}).get('title', fid))}</a> "
        attacker = f"<tr><th>Attacker needs</th><td>{esc(c['attacker'])}</td></tr>" if c.get("attacker") else ""
        out += (f"<article class=rchain><h3>{pill(c.get('severity', 'Info'))} {esc(c.get('title', ''))}</h3>"
                f"<table class=fmeta>{attacker}<tr><th>Impact</th><td>{esc(c.get('impact', ''))}</td></tr></table>"
                f"<h4>Attack path</h4><ol class=path>{steps}</ol>"
                + (f"<p class=muted>Findings in this chain: {links}</p>" if links else "") + "</article>")
    return out


@app.get("/scan/{scan_id}/report", response_class=HTMLResponse)
def report_page(request: Request, scan_id: str):
    view = view_of(scan_id)
    if not view or not view["report"]:
        raise HTTPException(404, "No report for this scan")
    findings, counts = sorted_findings(view["report"]), sev_counts(view["report"])
    baseline_count = len((read_json(scan_dir(scan_id) / "baseline.json") or {}).get("results", []))
    cov_caveats = (read_json(scan_dir(scan_id) / "coverage.json") or {}).get("caveats", [])
    cov_banner = (f"<div class=covwarn><b>Coverage note.</b><ul class=plain>"
                  + "".join(f"<li>{esc(c)}</li>" for c in cov_caveats) + "</ul></div>") if cov_caveats else ""
    cov_limits = "".join(f"<li>{esc(c)}</li>" for c in cov_caveats)
    when = datetime.fromtimestamp(view["created"]).strftime("%d %B %Y")
    worst = sev_of(findings[0]) if findings else "Info"
    surface = attack_surface(scan_dir(scan_id) / "apktool" / "AndroidManifest.xml")
    smp = sample(view.get("fixture") or "")
    control = [("Application", esc(smp["label"] if smp else view["name"])),
               ("Package", f"<code>{esc(surface['package'])}</code>" if surface and surface["package"] else ""),
               ("Report", f"FLX-{esc(scan_id.upper())} · version 1.0"), ("Assessment date", when),
               ("Assessment type", "Static analysis of the supplied build"),
               ("Standards", "OWASP MASVS v2 · CVSS 4.0"),
               ("Findings", f"{len(findings)}" + (" (" + ", ".join(
                   f"{counts[s]} {s.lower()}" for s in SEVS if counts[s]) + ")" if findings else "")),
               ("Overall risk", pill(worst, RISK[worst]) if findings else "No issues found")]
    sections = ["Executive summary", "Scope and method", "Summary of findings", "Detailed findings",
                "Attack chains", "OWASP MASVS coverage", "Appendix: severity ratings"]
    toc = "".join(f"<li><a href='#s{n}'>{esc(t)}</a></li>" for n, t in enumerate(sections, 1))
    h = lambda n: f"<h2 id='s{n}'><span class=secno>{n}</span>{esc(sections[n - 1])}</h2>"  # noqa: E731

    top = max(counts.values()) or 1
    dist = "".join(
        f"<tr><td>{pill(s)}</td><td class=num>{counts[s]}</td><td class=barcell><span class='sev-{s}' "
        f"style='width:{round(100 * counts[s] / top)}%'></span></td></tr>" for s in SEVS)
    key = "".join(f"<li><a href='#r-{finding_id(i, f)}'>{esc(f.get('id') or '')}</a> {esc(f.get('title', ''))} "
                  f"<span class=muted>({esc(sev_of(f))}, {esc(location(f, short=True))})</span></li>"
                  for i, f in enumerate(findings[:5], 1))
    urgent = counts["Critical"] + counts["High"]
    index = "".join(
        f"<tr><td><a href='#r-{finding_id(i, f)}'>{esc(f.get('id') or i)}</a></td><td>{esc(f.get('title', ''))}</td>"
        f"<td>{pill(sev_of(f))}</td><td class=num>{esc(f.get('cvss_score') or '–')}</td><td>{esc(f.get('masvs_id', ''))}</td>"
        f"<td><code>{esc(location(f, short=True))}</code></td></tr>" for i, f in enumerate(findings, 1))
    bands = "".join(f"<tr><td>{pill(s)}</td><td class=num>{rng}</td><td>{esc(meaning)}</td></tr>"
                    for s, rng, meaning in SEVERITY_BANDS)

    compare = (f"<p>Automated scanning flagged <b>{baseline_count}</b> candidate location(s). Reading the code behind "
               f"each, the agent reported <b>{len(findings)}</b> confirmed finding(s), and adds categories a pattern "
               "scanner does not detect: validated hardcoded secrets, known-CVE dependencies and multi-step attack "
               "chains.</p>") if baseline_count else ""
    summary = (summary_text(view, findings, counts) + compare
               + "<div class=cols><div><h3>Findings by severity</h3><table class=dist>" + dist + "</table></div>"
               + "<div><h3>Findings by area</h3>" + areas_table(findings) + "</div></div>"
               + f"<h3>Most serious issues</h3><ol class=keylist>{key}</ol>"
               + "<h3>Recommended actions</h3><ol class=plain>"
               + (f"<li>Fix the {plural(urgent, 'critical and high finding')} before the next release. Section 4 gives the "
                  "evidence and a fix for each.</li>" if urgent else "")
               + "<li>Scan the fixed build again. The retest view lists which findings are gone, which remain and any new ones.</li>"
               + "<li>Cover the controls marked not assessed in section 5 with dynamic testing and a backend review.</li></ol>"
               ) if findings else "<p>No security issues were found in this app.</p>"

    body = (
        f"<div class='noprint reportbar'><a href='/scan/{scan_id}'>&larr; Back to the scan</a>"
        "<span class=muted>In the print dialog, choose Save as PDF and turn off Headers and footers.</span>"
        "<button class=btn type=button id=print>Print / Save as PDF</button></div>"
        f"<div class=sheet><section class=cover><div class=covertop><span class=brand>{LOGO}"
        "Felix</span><span class=conf>Confidential</span></div>"
        f"<div><p class=doctype>Security assessment report</p><h1>{esc(smp['label'] if smp else view['name'])}</h1>"
        "<p class=sub>Android application · static analysis</p></div>"
        "<table class=control>" + "".join(f"<tr><th>{k}</th><td>{v}</td></tr>" for k, v in control if v) + "</table>"
        "<p class=fine>This report describes weaknesses in the application named above. It is intended for the "
        "application's owner and should not be passed on without their consent.</p></section>"
        f"<nav class=toc aria-label=Contents><h2>Contents</h2><ol>{toc}</ol></nav>"
        + h(1) + cov_banner + summary
        + h(2)
        + "<p>This is a static assessment: the supplied Android build was unpacked and its code, resources and manifest "
          "were read. The app was not run and no live system was tested.</p>"
          "<p>Automated checks first flag candidate issues. An AI analyst then reads the code behind each one, rejects false "
          "alarms, looks for issues the checks cannot see, and reports only what it can point to in the code. Each finding "
          "is mapped to an OWASP MASVS control and scored with CVSS 4.0; its severity is the rating of that score "
          "(see the appendix).</p>"
          "<h3>Limits of this assessment</h3><ul class=plain>" + cov_limits
          + "<li>Issues that only appear at run time, on the server, or in third-party libraries are out of scope.</li>"
          "<li>Only the application's own package was reviewed; bundled libraries were not.</li>"
          "<li>The absence of a finding is not proof that a control is met.</li></ul>"
        + triage_html(view)
        + h(3) + table("rindex", ["ID", "Finding", "Severity", "CVSS", "MASVS", "Location"], index, "No findings.")
        + h(4) + ("".join(report_finding(i, f) for i, f in enumerate(findings, 1)) or "<p>None.</p>")
        + h(5) + report_chains(view["report"], findings)
        + h(6) + coverage_panel(findings)
        + h(7) + "<p>Severity is the CVSS 4.0 qualitative rating of each finding's base score.</p>"
        + table("bands", ["Rating", "CVSS score", "What it means"], bands, "")
        + f"<p class=fine>End of report FLX-{esc(scan_id.upper())}.</p></div>")
    return page(request, f"{view['name']} report", body, bare=True)


@app.post("/scan/{scan_id}/ask")
async def ask(scan_id: str, finding: str = Form(...), question: str = Form(...)):
    view = view_of(scan_id)
    f = next((f for i, f in enumerate(sorted_findings((view or {}).get("report") or {}), 1)
              if finding_id(i, f) == finding), None)
    question = question.strip()[:400]
    if not f or not question:
        raise HTTPException(404, "Unknown finding")
    excerpt = ""
    p = source_path(scan_dir(scan_id), f.get("file", ""))
    if p and p.stat().st_size <= SOURCE_MAX:
        lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
        at = f["line"] if isinstance(f.get("line"), int) else 1
        lo, hi = max(0, at - 30), min(len(lines), at + 30)
        excerpt = (f"\n\nCode ({f.get('file')}, lines {lo + 1}-{hi}):\n"
                   + "\n".join(f"{n}: {t}" for n, t in enumerate(lines[lo:hi], lo + 1)))
    try:
        answer = await run_agent.ask(f"Finding:\n{json.dumps(f, indent=2)}{excerpt}\n\nQuestion: {question}")
    except Exception:  # noqa: BLE001 - whatever went wrong, the page gets a usable message
        raise HTTPException(502, "The analyst could not answer right now. Try again in a moment.")
    return {"answer": scrub(answer) or "No answer was returned."}


@app.get("/scan/{scan_id}", response_class=HTMLResponse)
def scan_page(request: Request, scan_id: str):
    view = view_of(scan_id)
    if not view:
        return page(request, "Not found",
                    "<div class=card>That scan does not exist. <a href='/scans'>Back to all scans</a></div>", status=404)
    sid, status, live = view["id"], view["status"], view["status"] in ACTIVE
    base = f"/scan/{sid}"

    if live:
        actions = post_button(f"{base}/cancel", "Stop scan", "btn secondary danger", "Stop this scan?")
    else:
        actions = ""
        if view["report"]:
            actions += f"<a class=btn href='{base}/report' target=_blank rel=noopener>Open report</a>"
        actions += post_button(f"{base}/rerun", "Rescan")
        if view["report"]:
            actions += (f"<span class=exports>Export <a href='{base}/report.md'>Markdown</a>"
                        f"<a href='{base}/report.json'>JSON</a>"
                        f"<a href='{base}/report.sarif'>SARIF</a></span>")
        actions += post_button(f"{base}/delete", "Delete", "link danger",
                               f"Delete the scan of {view['name']}? This removes its report.")

    started = datetime.fromtimestamp(view["created"]).strftime("%d %b %Y, %H:%M")
    smp = sample(view.get("fixture") or "")
    head = (
        f"<div class=pagehead><div><h1><a class=back href='/scans' aria-label='Back to all scans'>&larr;</a> "
        f"{esc(view['name'])} {badge(status)}</h1>"
        f"<p class=muted>{esc(smp['label'] + ' · ') if smp else ''}Static security assessment · started {started} · "
        f"<span id=elapsed>{esc(fmt_dur(view.get('duration')))}</span></p></div>"
        f"<div class=actions>{actions}</div></div>")

    banner = ""
    if status == "error":
        msg = next((e.get("msg", "") for e in reversed(events_of(sid)) if e["kind"] == "error"), "Unknown error")
        hint = error_hint(msg)  # matched on the raw message; the client only sees the scrubbed one
        banner = ("<div class='banner error' role=alert><b>The scan could not be completed.</b>"
                  + (f"<p>{esc(hint)}</p>" if hint else "")
                  + f"<details><summary>Technical details</summary><span class=pre>{esc(scrub(msg))}</span></details></div>")
    elif status == "interrupted":
        banner = ("<div class='banner warn' role=alert><b>This scan was interrupted.</b> The service restarted "
                  "while it was running. Rescan the app to get a report.</div>")
    elif status == "cancelled":
        banner = "<div class='banner warn' role=alert><b>This scan was stopped.</b></div>"
    evd = read_json(scan_dir(sid) / "eval.json") if is_research(request) and view.get("fixture") else None
    if evd and evd["total_planted"]:
        banner += (f"<div class='banner note'><b>Research view.</b> Against the answer key: agent "
                   f"{evd['agent']['detected']}/{evd['total_planted']}, Semgrep {evd['baseline']['detected']}/"
                   f"{evd['total_planted']}. <a href='/benchmark'>Open the benchmark</a></div>")

    steps = "".join(
        f"<li class=step data-phase='{pid}'><span class=dot aria-hidden=true></span>"
        f"<span class=lbl>{label}</span><span class=dur></span></li>" for pid, label in PHASES)
    progress = (
        f"<div class='card progress'>"
        f"<details class=stepwrap open><summary>Pipeline</summary><ol class=stepper>{steps}</ol></details>"
        "<div class=counters><span><b id=c-tools>0</b> review steps</span><span><b id=c-files>0</b> files reviewed</span>"
        f"<span id=working class=working {'' if live else 'hidden'}>working…</span></div></div>")

    feed = f"<div id=feed class='card{' live' if live else ''}' aria-live=polite aria-label='Assessment activity'></div>"
    panels = []  # (tab id, label, html)
    if view["report"]:
        findings = sorted_findings(view["report"])
        panels += [("overview", "Overview", overview_panel(view, progress)),
                   ("findings", f"Findings <span class=n>{len(findings)}</span>", findings_panel(view))]
        chains = chains_panel(view)
        if chains:
            n = len(view["report"].get("chains") or [])
            panels.append(("chains", f"Attack chains <span class=n>{n}</span>", chains))
        surface = surface_panel(scan_dir(sid), findings)
        if surface:
            panels.append(("surface", "Attack surface", surface))
        panels.append(("coverage", "MASVS coverage", coverage_panel(findings)))
        prev = previous_scan(view)
        if prev:
            panels.append(("retest", "Retest", retest_panel(view, prev)))
        panels.append(("activity", "Activity", feed))
    else:  # no report yet: the progress card leads and the activity is the page
        panels.append(("activity", "Activity", progress + feed))

    tabs = "<div class=tabs role=tablist>" + "".join(
        f"<button role=tab type=button data-tab='{pid}'>{label}</button>" for pid, label, _ in panels) + "</div>"
    sections = "".join(f"<section role=tabpanel data-panel='{pid}'>{body}</section>" for pid, _, body in panels)

    return page(request, view["name"], head + banner + tabs + sections,
                attrs=f"data-scan='{sid}' data-status='{esc(status)}' data-created='{view['created']}'")


@app.get("/scan/{scan_id}/stream")
async def stream(scan_id: str):
    job = JOBS.get(scan_id)
    if job:
        async def gen():
            idx = 0
            while True:
                while idx < len(job.events):
                    e = client_event(job.events[idx])
                    if e:
                        yield f"data: {json.dumps(e)}\n\n"
                    idx += 1
                if job.status not in ACTIVE:
                    yield "event: end\ndata: {}\n\n"
                    return
                await asyncio.sleep(0.3)
    else:
        events = [e for e in map(client_event, events_of(scan_id)) if e]

        async def gen():
            for e in events:
                yield f"data: {json.dumps(e)}\n\n"
            yield "event: end\ndata: {}\n\n"

    return StreamingResponse(gen(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


if __name__ == "__main__":  # self-check of the pure helpers
    for bad in ("..", "../x", "ABCDEF12", "0123456", ""):
        try:
            scan_dir(bad)
            raise AssertionError(f"scan_dir accepted {bad!r}")
        except HTTPException:
            pass
    assert scan_dir("0123abcd") == SCANS / "0123abcd"
    assert clean_name("../../my app!.apk") == "myappapk" and clean_name("!!") == "app"
    assert (fmt_dur(None), fmt_dur(42), fmt_dur(260)) == ("", "42s", "4m 20s")
    rep = {"findings": [{"severity": "Low", "title": "b", "id": "F-2"},
                        {"severity": "Critical", "title": "a", "id": "F-1", "evidence": "x = 1", "line": 3, "file": "A.java"},
                        {"severity": "bogus", "title": "c"}]}
    assert sev_counts(rep) == {"Critical": 1, "High": 0, "Medium": 0, "Low": 1, "Info": 1}
    assert [f["title"] for f in sorted_findings(rep)] == ["a", "b", "c"]
    md = report_md({"name": "t", "created": 0, "report": rep})
    assert "## [Critical] a" in md and "`A.java:3`" in md and md.index("[Critical]") < md.index("[Low]")
    assert "source pipeline/env.sh" in error_hint("Exception: Not logged in · Please run /login")
    assert error_hint("something else") == ""
    assert short_input("Read", {"file_path": "/w/app/jadx/A.java"}, Path("/w/app")) == "jadx/A.java"
    assert "<script" not in finding_card(1, {"title": "<script>alert(1)</script>", "severity": "High"})
    assert scrub("Semgrep found 3 issues") == "Automated checks found 3 issues"
    assert scrub("Running Semgrep baseline (p/java, p/findsecbugs)…") == "Running automated checks…"
    assert client_report({"findings": [{"source": "semgrep", "title": "é \"q\""}]}) == \
        {"findings": [{"source": "automated checks", "title": "é \"q\"", "severity": "Info"}]}
    assert client_event({"kind": "result", "phase": "agent", "cost": 1}) is None
    assert client_event({"kind": "log", "phase": "baseline", "msg": "x"}) is None
    assert client_event({"kind": "tool", "phase": "agent", "name": "Bash", "detail": "semgrep --config p/java"})["detail"] == ""
    assert client_event({"kind": "text", "phase": "agent", "t": 1.5, "text": "I ran semgrep"}) == \
        {"kind": "text", "phase": "agent", "t": 1.5, "text": "I ran automated checks"}
    assert scrub("jadx/sources/com/a/B.java and apktool/AndroidManifest.xml") == "com/a/B.java and AndroidManifest.xml"
    assert scrub("decompiles it with jadx") == "decompiles it with jadx"
    assert area({"masvs_id": "MASVS-CRYPTO-1"}) == "Cryptography" and area({}) == "Other"
    html_out = overview_panel({"name": "t", "report": rep, "duration": 5}, "") + findings_panel({"id": "", "report": rep})
    assert "semgrep" not in html_out.lower() and "Overall risk" in html_out
    old = [{"title": "Password logged to logcat", "file": "a/Login.java", "evidence": 'Log.d("T", "pass=" + password);'},
           {"title": "Password stored in plaintext SharedPreferences", "file": "a/Login.java",
            "evidence": 'prefs.edit().putString("password", password).apply();'},
           {"title": "AES in ECB mode", "file": "a/Crypto.java", "evidence": 'Cipher.getInstance("AES/ECB/NoPadding")'}]
    new = [{"title": "User password kept in plaintext SharedPreferences", "file": "b/Login.java",
            "evidence": 'prefs.edit().putString("password", password).apply();'},
           {"title": "WebView bridge", "file": "b/Login.java", "evidence": 'web.addJavascriptInterface(new B(), "A");'}]
    r = retest(old, new)
    assert [f["title"] for f in r["gone"]] == ["Password logged to logcat", "AES in ECB mode"], r
    assert [f["title"] for f in r["still"]] == [new[0]["title"]] and [f["title"] for f in r["new"]] == ["WebView bridge"], r
    bank = TESTAPPS / "vulnbank"
    for bad in ("../../meta.json", "../vulnbank.key.json", "/etc/passwd", "nope.java"):
        assert source_path(bank, bad) is None, bad
    assert source_path(bank, "AndroidManifest.xml") == (bank / "apktool" / "AndroidManifest.xml").resolve()
    assert source_path(bank, "com/vulnbank/app/Crypto.java").name == "Crypto.java"
    surf = attack_surface(bank / "apktool" / "AndroidManifest.xml")
    assert surf["package"] == "com.vulnbank.app" and surf["flags"]["debuggable"] == "true"
    assert [(c["kind"], c["name"], c["exported"], c["launcher"]) for c in surf["components"]] == [
        ("activity", "LoginActivity", True, True), ("receiver", "TransferReceiver", True, False),
        ("provider", "AccountProvider", True, False)], surf
    assert attack_surface(bank / "missing.xml") is None
    cov = coverage_panel([{"masvs_id": "MASVS-CRYPTO-1", "severity": "High"}, {"masvs_id": "MASVS-CRYPTO-9"}])
    assert "1 finding" in cov and "+1 not tied to one control" in cov and "Not assessed" in cov
    tri = triage_html({"baseline_count": 5, "report": {"findings": [{"source": "agent"}, {"source": "automated checks"}],
                                                       "dismissed": [{"rule": "a.b.md5", "file": "x/C.java", "line": 3, "reason": "cache key"}]}})
    assert "<td class=num>5</td>" in tri and "cache key" in tri and "md5" in tri and triage_html({"report": {}}) == ""
    assert {s["fixture"] for s in samples()} >= {"vulnbank", "vulnbank-v2", "medtrack", "shopdrop"}
    assert [cvss_band(x) for x in (9.3, "8.7", 4, 0.1, 0, None, "n/a")] == ["Critical", "High", "Medium", "Low", "Info", None, None]
    assert sev_of({"severity": "Critical", "cvss_score": 8.7}) == "High" and sev_of({"severity": "Low"}) == "Low"
    assert client_report({"findings": [{"severity": "Critical", "cvss_score": 6.9}]})["findings"][0]["severity"] == "Medium"
    rf = report_finding(1, {"id": "F-01", "title": "<x>", "severity": "High", "cvss_score": 7.5, "file": "a/B.java", "line": 3,
                            "evidence": "<script>", "description": "d", "recommendation": "r"})
    assert "&lt;script&gt;" in rf and "<script>" not in rf and "B.java:3" in rf and "sev-High" in rf
    print("selftest OK")
