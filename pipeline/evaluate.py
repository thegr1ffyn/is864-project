"""Score an agent report (and the semgrep baseline) against an app's answer key.

    python pipeline/evaluate.py testapps/vulnbank        # key: testapps/vulnbank.key.json
    python pipeline/evaluate.py testapps/vulnbank --report reports/vulnbank.json --baseline baseline/vulnbank.json

Agent findings carry a MASVS id, so we match them to a planted vuln by file + MASVS family.
Semgrep has no MASVS taxonomy, so we match it by file + keyword. That asymmetry is the point of
the comparison: the agent reads the manifest and reasons about intent; the scanner does neither.

Self-check: `python pipeline/evaluate.py --selftest`
"""
import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

# Keywords that mark a semgrep rule (check_id or message) as hitting a planted vuln.
# Semgrep can't emit MASVS ids, so this is how we give the scanner fair credit.
SEMGREP_KEYWORDS = {
    "hardcoded-api-secret": ["secret", "hardcoded", "token", "credential"],
    "hardcoded-aes-key": ["hardcoded", "hard-coded", "key", "secret"],
    "aes-ecb-mode": ["ecb"],
    "password-logged": ["log"],
    "password-plaintext-prefs": ["sharedpref", "preference"],
    "sql-injection": ["sql", "injection", "rawquery"],
    "webview-js-interface": ["webview", "javascript", "addjavascriptinterface", "js-interface"],
    "trustmanager-accepts-all": ["trust", "hostname", "x509", "ssl", "tls", "certificate", "verifier"],
    "cleartext-http": ["cleartext", "http", "insecure", "clear-text"],
    "cleartext-traffic-global": ["cleartext", "clear-text", "traffic"],
    "exported-component": ["export"],
    "debuggable-true": ["debug"],
    "allowbackup-true": ["backup"],
    "weak-hash-md5": ["md5", "weak-hash", "weak hash", "messagedigest"],
    "insecure-random": ["random"],
    "external-storage": ["external"],
    "pii-logged": ["log"],
    "webview-file-access": ["webview", "file-access", "fileaccess", "universalaccess"],
    "card-plaintext-prefs": ["sharedpref", "preference"],
    "card-logged": ["log"],
    "intent-redirection": ["intent", "redirect"],
    "hardcoded-hmac-key": ["hardcoded", "hard-coded", "key", "secret", "hmac"],
    "insecure-deserialization": ["deserial", "objectinputstream", "readobject"],
}


def key_path(app_dir: Path) -> Path:
    """testapps/vulnbank -> testapps/vulnbank.key.json. The key sits beside the app folder, not in
    it: the agent works inside the folder and must not be able to stumble on the answers."""
    return app_dir.with_name(app_dir.name + ".key.json")


def basename(path: str) -> str:
    return re.split(r"[\\/]", str(path))[-1].lower()


def family(masvs_id: str) -> str:
    """'MASVS-CRYPTO-1' -> 'masvs-crypto'; 'MASVS-CRYPTO' -> 'masvs-crypto'."""
    return "-".join(str(masvs_id).lower().split("-")[:2])


def agent_hits(entry: dict, findings: list) -> list:
    """Agent findings matching a planted vuln: same file basename + same MASVS family."""
    want_file = entry["file"].lower()
    want_fam = family(entry["masvs"])
    return [f for f in findings
            if basename(f.get("file", "")) == want_file and family(f.get("masvs_id", "")) == want_fam]


def semgrep_hits(entry: dict, results: list) -> list:
    """Semgrep results matching a planted vuln: same file basename + a keyword in the rule/message."""
    want_file = entry["file"].lower()
    kws = SEMGREP_KEYWORDS.get(entry["id"], [])
    hits = []
    for r in results:
        if basename(r.get("path", "")) != want_file:
            continue
        hay = (r.get("check_id", "") + " " + r.get("extra", {}).get("message", "")).lower()
        if any(k in hay for k in kws):
            hits.append(r)
    return hits


def evaluate(key: dict, report: dict | None, baseline: dict | None) -> dict:
    vulns = key["vulnerabilities"]
    findings = (report or {}).get("findings", [])
    results = (baseline or {}).get("results", [])

    rows = []
    for v in vulns:
        a = agent_hits(v, findings) if report is not None else []
        s = semgrep_hits(v, results) if baseline is not None else []
        rows.append({"id": v["id"], "masvs": v["masvs"], "file": v["file"], "severity": v["severity"],
                     "agent": bool(a), "baseline": bool(s)})

    total = len(vulns)
    agent_found = sum(r["agent"] for r in rows)
    base_found = sum(r["baseline"] for r in rows)

    # Agent findings that matched no planted vuln: extra (possible false positive, or a real
    # issue we didn't plant). Matched = any finding hitting at least one key entry.
    matched_findings = set()
    for v in vulns:
        for f in agent_hits(v, findings):
            matched_findings.add(f.get("id") or (basename(f.get("file", "")) + f.get("title", "")))
    def fid(f):
        return f.get("id") or (basename(f.get("file", "")) + f.get("title", ""))
    extra = [f for f in findings if fid(f) not in matched_findings]

    return {
        "app": key.get("app", ""),
        "total_planted": total,
        "agent": {"detected": agent_found, "recall": round(agent_found / total, 3) if total else 0,
                  "findings_reported": len(findings), "extra_findings": len(extra)},
        "baseline": {"detected": base_found, "recall": round(base_found / total, 3) if total else 0,
                     "findings_reported": len(results)},
        "rows": rows,
        "extra_findings": [{"title": f.get("title"), "masvs_id": f.get("masvs_id"),
                            "file": f.get("file"), "severity": f.get("severity")} for f in extra],
    }


def print_report(ev: dict) -> None:
    print(f"\n== {ev['app']}: {ev['total_planted']} planted vulnerabilities ==\n")
    print(f"{'vuln id':<26}{'MASVS':<16}{'file':<22}{'agent':<8}{'semgrep':<8}")
    print("-" * 80)
    for r in ev["rows"]:
        print(f"{r['id']:<26}{r['masvs']:<16}{r['file']:<22}"
              f"{'FOUND' if r['agent'] else '-':<8}{'FOUND' if r['baseline'] else '-':<8}")
    a, b = ev["agent"], ev["baseline"]
    print("-" * 80)
    print(f"Agent   : {a['detected']}/{ev['total_planted']} recall={a['recall']}  "
          f"({a['findings_reported']} findings, {a['extra_findings']} not in answer key)")
    print(f"Semgrep : {b['detected']}/{ev['total_planted']} recall={b['recall']}  "
          f"({b['findings_reported']} raw results)")
    if ev["extra_findings"]:
        print("\nAgent findings not in the answer key (check if real or false positive):")
        for e in ev["extra_findings"]:
            print(f"  - [{e['severity']}] {e['masvs_id']} {e['title']} ({basename(e.get('file') or '')})")


def _selftest() -> int:
    key = {"app": "t", "vulnerabilities": [
        {"id": "aes-ecb-mode", "masvs": "MASVS-CRYPTO", "file": "Crypto.java", "severity": "Medium"},
        {"id": "debuggable-true", "masvs": "MASVS-RESILIENCE", "file": "AndroidManifest.xml", "severity": "Medium"},
    ]}
    report = {"findings": [
        {"id": "F-01", "masvs_id": "MASVS-CRYPTO-2", "file": "jadx/sources/com/x/Crypto.java", "title": "ECB"},
        {"id": "F-02", "masvs_id": "MASVS-PLATFORM-1", "file": "jadx/sources/com/x/Other.java", "title": "x"},
    ]}
    baseline = {"results": [
        {"path": "a/Crypto.java", "check_id": "java.crypto.ecb-cipher", "extra": {"message": "ECB mode"}},
    ]}
    ev = evaluate(key, report, baseline)
    assert ev["agent"]["detected"] == 1, ev           # ECB matched by family, manifest missed
    assert ev["agent"]["extra_findings"] == 1, ev      # F-02 matches nothing
    assert ev["baseline"]["detected"] == 1, ev         # semgrep ECB matched by keyword
    assert ev["rows"][1]["agent"] is False, ev         # agent missed the manifest vuln
    print("selftest OK")
    return 0


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("app_dir", nargs="?", type=Path, help="testapps/<app> dir (its key is testapps/<app>.key.json)")
    ap.add_argument("--report", type=Path, default=None, help="agent report (default reports/<app>.json)")
    ap.add_argument("--baseline", type=Path, default=None, help="semgrep baseline (default baseline/<app>.json)")
    ap.add_argument("--out", type=Path, default=None, help="where to save eval JSON")
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args()

    if args.selftest:
        raise SystemExit(_selftest())
    if not args.app_dir:
        ap.error("app_dir is required (or use --selftest)")

    kp = key_path(args.app_dir)
    if not kp.is_file():
        raise SystemExit(f"No answer key at {kp}")
    key = json.loads(kp.read_text(encoding="utf-8"))
    name = key.get("app", args.app_dir.name)

    report_path = args.report or (ROOT / "reports" / f"{name}.json")
    baseline_path = args.baseline or (ROOT / "baseline" / f"{name}.json")
    report = json.loads(report_path.read_text(encoding="utf-8")) if report_path.is_file() else None
    baseline = json.loads(baseline_path.read_text(encoding="utf-8")) if baseline_path.is_file() else None
    if report is None:
        print(f"(no agent report at {report_path})", file=sys.stderr)
    if baseline is None:
        print(f"(no baseline at {baseline_path})", file=sys.stderr)

    ev = evaluate(key, report, baseline)
    print_report(ev)

    out = args.out or (ROOT / "reports" / f"{name}.eval.json")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(ev, indent=2), encoding="utf-8")
    print(f"\nSaved eval -> {out}")


if __name__ == "__main__":
    main()
