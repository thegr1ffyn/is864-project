"""Decompile an APK into a workspace folder (jadx -> Java, apktool -> manifest/resources/smali).

Usage:
    python pipeline/decompile.py apps/vulnerable.apk
    python pipeline/decompile.py apps/vulnerable.apk -o workspace/vulnerable

Requires `jadx` and `apktool` on PATH (see README).
"""
import argparse
import collections
import re
import shutil
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def run_stream(cmd: list[str], on_line=None, procs: list | None = None, ok=(0,)) -> None:
    """Run cmd, feeding each output line to on_line (default: print) as it appears.

    Raises RuntimeError carrying the last lines of output if the exit code is not in `ok`.
    `procs`, if given, receives the Popen so a caller can terminate it (the web UI's Cancel).
    """
    print("+ " + " ".join(cmd), flush=True)
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            text=True, encoding="utf-8", errors="replace")
    if procs is not None:
        procs.append(proc)
    tail = collections.deque(maxlen=15)
    for line in proc.stdout:
        line = line.rstrip()
        if line:
            tail.append(line)
            (on_line or print)(line)
    if proc.wait() not in ok:
        raise RuntimeError(f"{cmd[0]} failed (exit {proc.returncode}):\n" + "\n".join(tail))


def app_source_dir(app_dir: Path) -> Path:
    """The app's own code inside jadx/ (the manifest package), so scanners and the agent skip
    bundled libraries (androidx, kotlin, okhttp3, ...). Falls back to all of jadx/."""
    jadx = app_dir / "jadx"
    manifest = app_dir / "apktool" / "AndroidManifest.xml"
    m = None
    if manifest.is_file():
        m = re.search(r'<manifest[^>]*\bpackage="([\w.]+)"',
                      manifest.read_text(encoding="utf-8", errors="replace"))
    parts = m.group(1).split(".") if m else []
    while len(parts) >= 2:  # com.acme.app.debug -> com.acme.app -> com.acme
        d = jadx / "sources" / Path(*parts)
        if d.is_dir():
            return d
        parts.pop()
    return jadx


def decompile(apk: Path, out_dir: Path, on_line=None, procs: list | None = None) -> Path:
    if not apk.is_file():
        raise SystemExit(f"APK not found: {apk}")
    for tool in ("jadx", "apktool"):
        if shutil.which(tool) is None:
            raise SystemExit(f"'{tool}' not found on PATH. Install it first (see README).")

    out_dir.mkdir(parents=True, exist_ok=True)
    # jadx exits 1 when a few methods fail to decompile, which is normal on real apps.
    run_stream(["jadx", str(apk), "-d", str(out_dir / "jadx")], on_line, procs, ok=(0, 1))
    if not (out_dir / "jadx" / "sources").is_dir():
        raise RuntimeError("jadx produced no sources/ directory — is this a valid APK?")
    run_stream(["apktool", "d", "-f", str(apk), "-o", str(out_dir / "apktool")], on_line, procs)
    print(f"\nDecompiled -> {out_dir}")
    return out_dir


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("apk", type=Path, help="path to the .apk")
    ap.add_argument("-o", "--out", type=Path, default=None,
                    help="workspace dir (default: workspace/<apkname>)")
    args = ap.parse_args()
    out = args.out or (ROOT / "workspace" / args.apk.stem)
    decompile(args.apk, out)


if __name__ == "__main__":
    main()
