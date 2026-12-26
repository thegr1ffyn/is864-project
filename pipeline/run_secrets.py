"""Deterministic secrets scan with gitleaks: hardcoded API keys, tokens, private keys and
credentials in the app's own code and resources. Runs every scan, independent of the LLM and
of semgrep. Scans the app's package source plus apktool resources (strings.xml, assets)."""
import json
import tempfile
from pathlib import Path

from decompile import run_stream, app_source_dir


def _redact(secret: str) -> str:
    """Show enough to recognize a secret without reprinting it whole."""
    s = (secret or "").strip()
    return s if len(s) <= 12 else f"{s[:6]}…{s[-4:]}"


def run_gitleaks(app_dir: Path, on_line=None, procs: list | None = None) -> list[dict]:
    """Return a de-duplicated list of {rule, file, line, secret, match} for the app's own code+resources."""
    targets = [app_source_dir(app_dir)]
    targets += [p for p in (app_dir / "apktool" / s for s in ("res", "assets")) if p.exists()]

    findings, seen = [], set()
    with tempfile.TemporaryDirectory() as td:
        for i, target in enumerate(targets):
            out = Path(td) / f"gl{i}.json"
            # --exit-code 0: gitleaks exits 1 when it finds leaks; we treat finding some as success.
            run_stream(["gitleaks", "dir", str(target), "--report-format", "json",
                        "--report-path", str(out), "--no-banner", "--exit-code", "0"],
                       on_line, procs, ok=(0,))
            for f in json.loads(out.read_text(encoding="utf-8") or "[]"):
                key = (f.get("File"), f.get("StartLine"), f.get("RuleID"))
                if key in seen:
                    continue
                seen.add(key)
                findings.append({"rule": f.get("RuleID"), "file": f.get("File"),
                                 "line": f.get("StartLine"), "secret": _redact(f.get("Secret", "")),
                                 "match": (f.get("Match", "") or "")[:160]})
    return findings


if __name__ == "__main__":
    import sys
    hits = run_gitleaks(Path(sys.argv[1]), on_line=lambda l: None)
    print(json.dumps(hits, indent=2))
    print(f"\n{len(hits)} potential secret(s).")
