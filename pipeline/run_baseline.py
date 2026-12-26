"""Baseline (no LLM): run Semgrep alone on a decompiled app, for the agent-vs-scanner comparison.

Usage:
    python pipeline/run_baseline.py workspace/vulnerable
"""
import argparse
import json
import tempfile
from pathlib import Path

from decompile import app_source_dir, run_stream

ROOT = Path(__file__).resolve().parents[1]

# Frozen baseline tool set (see README "Evaluation note"). All three load without a login.
CONFIGS = ["p/java", "p/findsecbugs", "p/security-audit"]


def run_semgrep(src: Path, on_line=None, procs: list | None = None) -> dict:
    """Run the baseline scanners on a source dir and return parsed semgrep JSON.
    Progress lines go to on_line; the JSON goes to a temp file so the two don't mix."""
    with tempfile.TemporaryDirectory() as td:
        out = Path(td) / "semgrep.json"
        # --no-git-ignore: scans run under a git-ignored dir (scans/<id>/), where semgrep would
        # otherwise skip every file as "ignored" and silently find nothing.
        cmd = ["semgrep", *[a for c in CONFIGS for a in ("--config", c)],
               "--no-git-ignore", "--json", "-o", str(out), str(src)]
        run_stream(cmd, on_line, procs, ok=(0, 1))  # semgrep exits 1 when it finds something
        return json.loads(out.read_text(encoding="utf-8"))


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("app_dir", type=Path, help="workspace/<app> directory")
    ap.add_argument("-o", "--out", type=Path, default=None)
    args = ap.parse_args()

    if not (args.app_dir / "jadx").is_dir():
        raise SystemExit(f"No jadx/ source in {args.app_dir}. Run decompile.py first.")

    out = args.out or (ROOT / "baseline" / f"{args.app_dir.name}.json")
    out.parent.mkdir(parents=True, exist_ok=True)
    data = run_semgrep(app_source_dir(args.app_dir))  # app package only, not bundled libraries
    out.write_text(json.dumps(data), encoding="utf-8")
    print(f"Saved {len(data.get('results', []))} semgrep findings -> {out}")


if __name__ == "__main__":
    main()
