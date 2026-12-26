"""Run the Claude Agent SDK security-analysis agent on one decompiled app directory.

Usage:
    python pipeline/run_agent.py workspace/vulnerable
    python pipeline/run_agent.py workspace/vulnerable -o reports/vulnerable.json

Auth: be logged into Claude Code (subscription) with ANTHROPIC_API_KEY unset, OR set
ANTHROPIC_API_KEY. See README.
"""
import argparse
import asyncio
import json
import os
import sys
from pathlib import Path

from claude_agent_sdk import (
    query,
    ClaudeAgentOptions,
    AssistantMessage,
    UserMessage,
    TextBlock,
    ThinkingBlock,
    ToolUseBlock,
    ToolResultBlock,
    ResultMessage,
)

from decompile import app_source_dir
from vulndb import SERVER as VULNDB_SERVER

ROOT = Path(__file__).resolve().parents[1]


def load_env(path: Path = ROOT / ".env") -> None:
    """Load KEY=VALUE lines from .env into the environment. Existing vars win, so the shell can
    still override. This is why the web app and CLI both work from a .env with no `source` step."""
    try:
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))
    except FileNotFoundError:
        pass


load_env()  # read .env before anything below (and before the SDK spawns `claude`)

SYSTEM_PROMPT = (ROOT / "agent" / "system_prompt.md").read_text(encoding="utf-8")
SCHEMA = (ROOT / "agent" / "report_schema.json").read_text(encoding="utf-8")

# None = use your Claude login's default model. Override with AGENT_MODEL in .env,
# e.g. AGENT_MODEL=claude-sonnet-4-6 for a cheaper model.
MODEL: str | None = os.environ.get("AGENT_MODEL") or None

PROMPT = f"""You are analyzing a decompiled Android application for security problems (static analysis only).

This working directory contains:
- `jadx/`    decompiled Java source (your main reading material)
- `apktool/` the decoded AndroidManifest.xml, resources, and smali
- `secrets.json` a gitleaks scan for hardcoded secrets (keys, tokens, credentials), when present

As you work, announce each stage you enter on its own line, exactly `STAGE: <name>`, before you
do that stage's work — use these names in this order: `Mapping the app`, `Mapping the attack
surface`, `Confirming scanner leads`, `Tracing data flow`, `Building attack chains`,
`Self-review`, `Writing the report`. This is how the live view shows what you are doing.

Steps:
1. Read `apktool/AndroidManifest.xml` and the network security config it references to map
   components, permissions, exported flags, `debuggable`/`allowBackup`, and the attack surface.
2. Explore the Java with Grep/Glob/Read. Run whatever scanners are installed and read their JSON,
   e.g. `semgrep --config p/java --config p/findsecbugs --config p/security-audit --json --quiet jadx/`.
   Probe for others and use them if present (`apkid`). Treat every hit as a lead.
   Read `secrets.json` if present (a gitleaks scan for hardcoded secrets); open the file+line each
   entry points to, confirm it is a real secret in context, and report confirmed ones as findings.
3. For EVERY candidate issue, open the exact file and confirm it by reading the code. Trace the
   data flow: where untrusted input enters (Intent extras, exported IPC, WebView/JS, network) and
   what dangerous sink it reaches. Follow it across files. Do not report anything you cannot point
   to in the code with a file path and line.
4. Connect findings into attack chains: when two or more weaknesses compose into an end-to-end
   exploit (entry point -> pivot -> impact), record it in `chains`.
5. Map each finding to an OWASP MASVS id (and a MASTG test where one fits), rate it with CVSS 4.0,
   and give a concrete fix.
6. Run the self-review pass from your system prompt, then write your final report as JSON to
   `report.json` in this directory, conforming to this schema:

{SCHEMA}

Known-vulnerable dependencies: when you find a bundled third-party library AND its version (an
`okhttp3` Version string, a `*.version`/`*.properties` under `META-INF/`, a `BuildConfig`), call the
`check_cves` tool (ecosystem `Maven`, name `group:artifact`, the version) for real published
advisories, and report the ones that apply with their CVE/GHSA id as the evidence in `source`.

Every finding needs `source`, and `dismissed` must list every scanner alert you rejected (see
"Triage of scanner alerts" in your system prompt).

Only write confirmed, evidence-backed findings. Mark anything you could not verify in code with
"confirmed": false and explain why in the description.
"""


VERIFY_SYSTEM = """You are a senior reviewer doing an independent verification of another analyst's draft
static-analysis findings for an Android app that your team built. Be skeptical: your job is to raise
precision. Confirm each finding against the actual code, drop the ones the evidence does not prove, and
fix any rating that is wrong. Do NOT invent new findings and do NOT relax the scope. Keep the schema."""

VERIFY_PROMPT = """A draft security report is in `report.json` in this directory. The decompiled app is in
`jadx/` and `apktool/`. Verify the report, do not rewrite it from scratch:
1. For EVERY finding, open the file it cites and read the code. If the evidence does not actually prove
   the issue, remove the finding (a false positive is worse than a short list). Keep every finding you
   can confirm in the code — do not drop real issues.
2. Make each `severity` equal the rating band of its `cvss_score` (>=9.0 Critical, 7.0-8.9 High, 4.0-6.9
   Medium, 0.1-3.9 Low); fix the vector and score if they disagree.
3. Remove duplicates and anything not security-relevant in this context.
4. Keep `chains`, `dismissed`, and every other field. Re-save the complete report to `report.json`.
Announce your progress with `STAGE: Independent verification`. Report only what survives."""


def _result_text(content) -> str:
    """A tool result's text, flattened and capped so a big file read or scanner dump can't flood the feed."""
    if isinstance(content, str):
        s = content
    elif isinstance(content, list):
        s = "\n".join((b.get("text") or "") if isinstance(b, dict) else (getattr(b, "text", "") or "")
                      for b in content)
    else:
        s = str(content or "")
    s = s.strip()
    lines = s.splitlines()
    if len(lines) > 8 or len(s) > 500:
        s = "\n".join(lines[:8])[:500].rstrip() + "\n… (truncated)"
    return s


async def _drive(prompt: str, options: ClaudeAgentOptions, emit) -> "ResultMessage | None":
    """Pump one agent conversation, streaming stage/thinking/text/tool/output/result events through emit."""
    result: ResultMessage | None = None
    async for message in query(prompt=prompt, options=options):
        if isinstance(message, AssistantMessage):
            for block in message.content:
                if isinstance(block, ThinkingBlock):
                    print(f"  [thinking] {block.thinking[:80]}", flush=True)
                    emit("thinking", text=block.thinking)
                elif isinstance(block, TextBlock):
                    print(block.text, flush=True)
                    rest = []
                    for ln in block.text.splitlines():
                        if ln.strip().upper().startswith("STAGE:"):
                            name = ln.split(":", 1)[1].strip()
                            if name:
                                emit("stage", text=name)
                        else:
                            rest.append(ln)
                    rest = "\n".join(rest).strip()
                    if rest:
                        emit("text", text=rest)
                elif isinstance(block, ToolUseBlock):
                    print(f"  [tool] {block.name}", flush=True)
                    emit("tool", name=block.name, input=block.input)
        elif isinstance(message, UserMessage):  # tool results come back on the user turn
            for block in message.content if isinstance(message.content, list) else []:
                if isinstance(block, ToolResultBlock):
                    out = _result_text(block.content)
                    if out:
                        emit("output", text=out, is_error=bool(block.is_error))
        elif isinstance(message, ResultMessage):
            result = message
            emit("result", subtype=message.subtype, is_error=message.is_error,
                 cost=message.total_cost_usd, turns=message.num_turns)
    return result


async def analyze(app_dir: Path, on_event=None) -> dict:
    """Run the agent on app_dir, then an independent verification pass. If on_event(kind, data) is given
    it's called live for every 'text', 'stage', 'tool' and 'result' event — what the web UI streams."""
    def emit(kind: str, **data):
        if on_event:
            on_event(kind, data)

    options = ClaudeAgentOptions(
        system_prompt=SYSTEM_PROMPT,
        allowed_tools=["Read", "Grep", "Glob", "Bash", "Write", "mcp__vulndb__check_cves"],
        mcp_servers={"vulndb": VULNDB_SERVER},
        thinking={"type": "adaptive", "display": "summarized"},  # stream the agent's reasoning to the UI
        cwd=str(app_dir),
        # Non-interactive: run tools without prompting. Only run this on your OWN test apps.
        permission_mode="bypassPermissions",
        # data-flow tracing + chain-building + a self-review pass need more turns than a flat scan
        max_turns=120,
        model=MODEL,
    )

    report_path = app_dir / "report.json"
    report_path.unlink(missing_ok=True)  # a report left by an earlier run must never pass as this run's

    prompt = PROMPT
    scope = app_source_dir(app_dir)
    if scope.name != "jadx":  # narrowed to the manifest package: keep the agent out of libraries
        rel = scope.relative_to(app_dir).as_posix()
        prompt += (f"\nScope: the app's own code is under `{rel}/`. Everything else in `jadx/` is "
                   f"bundled library code (androidx, kotlin, okhttp3, ...) and is out of scope: do "
                   f"not audit it, and point semgrep at `{rel}/` instead of `jadx/`.\n")

    result = await _drive(prompt, options, emit)
    if result is not None:
        if result.is_error:
            print(f"[agent ended: {result.subtype}]", file=sys.stderr)
        if result.total_cost_usd:
            print(f"[cost: ${result.total_cost_usd:.4f}, turns: {result.num_turns}]", file=sys.stderr)

    if not report_path.exists():
        raise SystemExit("Agent did not write report.json — check the transcript above.")
    draft = report_path.read_text(encoding="utf-8")  # keep the valid draft to fall back on

    # Precision pass: a second, skeptical read of every finding against the code. A separate pass catches
    # false positives the first pass talked itself into.
    vopts = ClaudeAgentOptions(system_prompt=VERIFY_SYSTEM,
                               allowed_tools=["Read", "Grep", "Glob", "Write", "mcp__vulndb__check_cves"],
                               mcp_servers={"vulndb": VULNDB_SERVER},
                               thinking={"type": "adaptive", "display": "summarized"},
                               cwd=str(app_dir), permission_mode="bypassPermissions", max_turns=40, model=MODEL)
    await _drive(VERIFY_PROMPT, vopts, emit)

    try:
        return json.loads(report_path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, FileNotFoundError):  # verification left it broken/missing: keep the draft
        report_path.write_text(draft, encoding="utf-8")
        return json.loads(draft)


ASK_SYSTEM = """You are a mobile application security analyst answering a developer's question about one
finding from a static security assessment of their own Android app. Answer only about this finding,
from the finding and the code excerpt you are given. Be concrete and brief (under 200 words unless
asked for code). Explain risk and remediation; when asked for a fix, show the corrected code. Do not
write exploit code or attack instructions. If the excerpt does not contain the answer, say so.
The answer is shown as plain text: no Markdown (no #, ** or ``` fences); put code on its own lines."""


async def ask(prompt: str) -> str:
    """One question about one finding: a single turn with no tools."""
    options = ClaudeAgentOptions(system_prompt=ASK_SYSTEM, allowed_tools=[], max_turns=1, model=MODEL)
    parts = []
    async for message in query(prompt=prompt, options=options):
        if isinstance(message, AssistantMessage):
            parts += [b.text for b in message.content if isinstance(b, TextBlock)]
    return "\n".join(parts).strip()


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("app_dir", type=Path, help="workspace/<app> directory (output of decompile.py)")
    ap.add_argument("-o", "--out", type=Path, default=None, help="where to save the report JSON")
    args = ap.parse_args()
    if not args.app_dir.is_dir():
        raise SystemExit(f"Not a directory: {args.app_dir}")

    report = asyncio.run(analyze(args.app_dir))

    out = args.out or (ROOT / "reports" / f"{args.app_dir.name}.json")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"\nSaved {len(report.get('findings', []))} findings -> {out}")


if __name__ == "__main__":
    main()
