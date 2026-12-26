# Felix — agentic Android static pentesting

Felix is an AI agent that performs **static** security analysis of Android apps. You give it an
APK (or a pre-decompiled app); it decompiles the code, runs security scanners for leads, then
**reads the actual source to confirm each issue**, traces how untrusted data flows through the
app, links separate weaknesses into end-to-end attack chains, and writes a structured report with
evidence, severity (CVSS 4.0), an OWASP MASVS/MASTG mapping, and a concrete fix.

It runs on the [Claude Agent SDK](https://code.claude.com/docs/en/agent-sdk/python) — the SDK's
built-in Read / Grep / Glob / Bash tools do the work; no LangGraph, no MCP servers.

## What it does

- **Decompile** an APK with jadx (Java) and apktool (manifest, resources, smali).
- **Baseline scan** with Semgrep alone, so you can compare the agent against a plain scanner.
- **Agent review** — the agent confirms every scanner lead in the code, finds issues scanners
  miss (manifest flags, exported components, the WebView JS bridge, insecure storage), traces
  data flow (source → sink), builds **attack chains** with the attacker's prerequisites, and runs
  an independent **verification pass** to cut false positives.
- **Report** — findings with evidence and a fix, attack chains, MASVS coverage, attack surface,
  and a printable report. A web console shows the whole assessment live.

## How it works

```
APK ──▶ decompile (jadx + apktool) ──▶ Semgrep baseline ──▶ agent review ──▶ verification ──▶ report.json
```

## Requirements

- **Python 3.10+**
- On your `PATH`: **jadx**, **apktool**, **semgrep**, **gitleaks**
  - jadx: <https://github.com/skylot/jadx/releases> (add `bin/` to PATH)
  - apktool: <https://apktool.org/docs/install/>
  - semgrep: `pip install semgrep`
  - gitleaks: <https://github.com/gitleaks/gitleaks/releases> (single binary; used for the secrets scan)
- A **Claude** login (run `claude` once and sign in) **or** an Anthropic **API key**.

## Install

```bash
git clone <your-repo-url> felix && cd felix
pip install -r requirements.txt
cp .env.example .env          # then edit .env (see below)
```

## Configure (`.env`)

Felix reads a `.env` file automatically — no `source` step. Copy `.env.example` to `.env` and set:

- **Model** — `AGENT_MODEL` (e.g. `claude-sonnet-4-6`). Leave unset for your plan's default.
- **Auth** — by default Felix uses your normal **Claude Code login** (`~/.claude`). To use a
  different config directory set `CLAUDE_CONFIG_DIR`; to use an API key set `ANTHROPIC_API_KEY`
  (bills per token, and overrides the login).

`.env` is git-ignored — keep your credentials out of the repo.

## Run

### Web console (recommended)

```bash
uvicorn web.app:app           # open http://127.0.0.1:8000
```

Click **New scan**, then **upload an APK** or pick one of the bundled sample apps. Watch the
assessment stream live (decompile → scanners → agent), then read the report. Each scan is a
self-contained folder under `scans/<id>/`.

> Keep it on `127.0.0.1`. The agent runs tools without prompting, so don't expose the console
> on a public network.

### Command line

```bash
# (optional) decompile a real APK yourself:
python pipeline/decompile.py path/to/app.apk -o testapps/myapp

python pipeline/run_baseline.py testapps/vulnbank   # scanners alone  -> baseline/vulnbank.json
python pipeline/run_agent.py    testapps/vulnbank   # the agent       -> reports/vulnbank.json
python pipeline/evaluate.py     testapps/vulnbank   # agent vs baseline vs the answer key
```

`python pipeline/check_auth.py` does one tiny real call to confirm your login/key works.

## Sample apps & benchmark

Four deliberately-vulnerable apps we wrote ourselves ship under `testapps/`, each laid out like
decompiler output, with a ground-truth answer key beside it (`testapps/<app>.key.json`, kept
outside the app folder so the agent can't read it). The **Benchmark** page (sidebar → Research
view) scores, per app, how many planted vulnerabilities the agent found versus Semgrep alone.

**Measured** (four apps, 39 planted issues, one run each): the agent found **35/39 (90%)** with
**no false positives**, versus **13/39 (33%)** for Semgrep alone. Treat these as indicative — the
apps are small, written by us, and each condition ran once.

## Limitations

Static analysis of decompiled code only — Felix never runs the app or touches a live system. It
is weaker on:

- **Obfuscated apps** (R8/ProGuard): renamed symbols make data-flow and chains hard.
- **Native / Flutter / React Native apps**: logic in `.so` or a JS bundle isn't decompiled to Java.
- **App bundles** (`.aab`, `.xapk`, split APKs): only a single `.apk` is supported.

The absence of a finding is not proof that a control is met.

## Scope & responsible use

Analyze only apps you own or have permission to test. Felix reads code; it does not attack
running systems. This project was built for coursework and research.

## Project layout

```
pipeline/
  decompile.py       APK -> jadx (Java) + apktool (manifest/resources)
  run_baseline.py    Semgrep alone -> baseline findings
  run_agent.py       the Claude Agent SDK agent -> report.json
  evaluate.py        report + baseline vs the answer key -> metrics
  check_auth.py      one-call auth check
agent/
  system_prompt.md   the methodology (MASVS, evidence rule, CVSS, attack chains)
  report_schema.json findings + chains schema
web/app.py           FastAPI console (upload, live view, report, benchmark)
testapps/            four self-built vulnerable apps + answer keys
```

## Team (IS-864, NUST)

- **Hamza** — the agent (`run_agent.py`, methodology prompt)
- **Hafsa** — baseline scanner, evaluation, web console
- **Zoha** — the test apps and answer keys

## Built with

jadx · apktool · Semgrep · FastAPI · the Claude Agent SDK
