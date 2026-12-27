# Felix — agentic Android static pentesting

Felix is an AI agent that does **static** security analysis of Android apps. Give it an APK; it
decompiles the code, runs scanners for leads, then **reads the actual source** to confirm each
issue, trace how untrusted data flows through the app, link separate weaknesses into end-to-end
attack chains, and write a report with evidence, a CVSS 4.0 score, an OWASP MASVS/MASTG mapping,
and a concrete fix. A web console runs the whole assessment live.

Built on the [Claude Agent SDK](https://code.claude.com/docs/en/agent-sdk/python).

![Felix dashboard](docs/screenshots/dashboard.png)

## Why it's different

A pattern scanner matches rules and hands you a list. Felix reads the code the way a human tester
would:

- **Confirms or dismisses every scanner alert**, with a written reason — so the report isn't
  padded with the duplicates and false alarms a raw scanner emits.
- **Finds what scanners miss** — manifest flags, exported components, the WebView JavaScript
  bridge, insecure storage — by reading the code and the manifest, not just matching patterns.
- **Traces data flow** from where untrusted input enters to where it's used.
- **Builds attack chains**: links separate findings into one path, with the attacker's
  prerequisites and the real-world impact.
- **Checks its own work** in a second, independent pass that drops anything the code doesn't prove.

On our benchmark the agent found **90%** of planted issues to a scanner's **33%**, with no false
positives.

## The pipeline

```
APK ─▶ decompile ─────▶ deterministic passes ───────────▶ AI review ─▶ verification ─▶ report
       jadx + apktool   Semgrep · secrets · signing ·     reads the    second pass    HTML/PDF ·
                        dependency CVEs · coverage         code                        MD · JSON · SARIF
```

Each scan is a self-contained folder under `scans/<id>/`.

**What runs:**

- **Decompile** — jadx (Java) and apktool (manifest, resources, smali).
- **Semgrep baseline** — a plain scanner run, kept separate so you can measure the agent against it.
- **Secrets** — gitleaks over the code and resources; the agent confirms each hit in context.
- **Signing** — a `keytool` check for a debug certificate, a weak signature algorithm, or v1-only
  signing (Janus, CVE-2017-13156).
- **Coverage** — flags what a Java review can't see: native / Flutter / React Native code, bundled
  `.so` libraries, heavy obfuscation. An app that looks clean only because its code was unreadable
  is never reported as clean.
- **AI review** — the agent confirms every lead in the code, finds what the scanners miss, traces
  data flow, builds attack chains, and can look up a bundled library's version against the OSV
  CVE database through a small in-process tool.
- **Verification** — a second, skeptical pass that removes anything unproven.
- **Report** — findings, attack chains, MASVS coverage, and attack surface, exportable as a
  printable PDF, Markdown, JSON, or **SARIF** (for GitHub code scanning).

## In the console

Every finding comes with the evidence, a CVSS 4.0 score and vector, the MASVS control, and a fix —
and you can ask the analyst a follow-up about any of them.

![A finding with evidence and a fix](docs/screenshots/findings.png)

Attack chains link individual weaknesses into one path, from entry point to impact. A scanner
finds the parts; connecting them is the analyst's job.

![Attack chains](docs/screenshots/attack-chains.png)

The **Benchmark** page scores the agent against the Semgrep baseline on sample apps whose
vulnerabilities we planted and recorded in an answer key.

![Agent vs. scanner benchmark](docs/screenshots/benchmark.png)

Each scan exports a client-ready report.

![Printable report](docs/screenshots/report.png)

## Benchmark

Four deliberately-vulnerable apps we wrote ourselves ship under `testapps/`, each laid out like
decompiler output, with a ground-truth answer key kept **outside** the app folder so the agent
can't read it. The **Benchmark** page (sidebar → Research view) scores, per app, how many planted
issues the agent found versus Semgrep alone.

**Measured** (four apps, 39 planted issues, one run each): the agent found **35/39 (90%)** with
**no false positives**, versus **13/39 (33%)** for Semgrep alone. Treat these as indicative — the
apps are small, written by us, and each condition ran once.

## Requirements

- **Python 3.10+**
- On your `PATH`: **jadx**, **apktool**, **semgrep**, **gitleaks**, **keytool** (any JDK)
  - jadx: <https://github.com/skylot/jadx/releases> (add `bin/` to PATH)
  - apktool: <https://apktool.org/docs/install/>
  - semgrep: `pip install semgrep`
  - gitleaks: <https://github.com/gitleaks/gitleaks/releases> (single binary; the secrets scan)
  - keytool: ships with any JDK (the signing check)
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
assessment stream live (decompile → scanners → agent), then read the report.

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

## Limitations

Static analysis of decompiled code only — Felix never runs the app or touches a live system. It
is weaker on:

- **Obfuscated apps** (R8/ProGuard): renamed symbols make data-flow and chains hard. The coverage
  pass flags this instead of hiding it.
- **Native / Flutter / React Native apps**: logic in `.so` or a JS bundle isn't decompiled to Java.
- **App bundles** (`.aab`, `.xapk`, split APKs): only a single `.apk` is supported.

The absence of a finding is not proof that a control is met.

## Scope & responsible use

Analyze only apps you own or have permission to test. Felix reads code; it does not attack
running systems. The sample apps in the screenshots are our own, written for this project. Built
for coursework and research.

## Project layout

```
pipeline/
  decompile.py       APK -> jadx (Java) + apktool (manifest/resources)
  run_baseline.py    Semgrep alone -> baseline findings
  run_secrets.py     gitleaks secrets pass
  cert.py            APK signing checks (keytool)
  coverage.py        framework / native / obfuscation detection
  vulndb.py          in-process tool: OSV / CVE dependency lookup
  run_agent.py       the Claude Agent SDK agent -> report.json
  evaluate.py        report + baseline vs the answer key -> metrics
  check_auth.py      one-call auth check
agent/
  system_prompt.md   the methodology (MASVS, evidence rule, CVSS, attack chains)
  report_schema.json findings + chains schema
web/app.py           FastAPI console (upload, live view, report, benchmark, SARIF)
testapps/            four self-built vulnerable apps + answer keys
docs/screenshots/    the images in this README
```

## Team (IS-864, NUST)

- **Hamza** — the agent (`run_agent.py`, methodology prompt, dependency-CVE tool)
- **Hafsa** — baseline scanner, evaluation, web console
- **Zoha** — the test apps and answer keys

## Built with

jadx · apktool · Semgrep · gitleaks · OSV · FastAPI · the Claude Agent SDK
