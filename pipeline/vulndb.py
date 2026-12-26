"""In-process MCP tool: cross-reference a bundled library version against the OSV.dev vulnerability
database. The agent identifies a library's Maven coordinates + version in the decompiled code and
calls this to get real published CVEs/GHSAs — impact beyond static pattern-matching, no scanner needed."""
import json
import urllib.request

from claude_agent_sdk import tool, create_sdk_mcp_server


def _fixed_versions(vuln: dict) -> str:
    out = {e["fixed"] for a in vuln.get("affected", []) for r in a.get("ranges", [])
           for e in r.get("events", []) if "fixed" in e}
    return ", ".join(sorted(out))


@tool(
    "check_cves",
    "Look up known published vulnerabilities (CVEs/GHSAs) for a bundled library version via OSV.dev. "
    "Use it whenever you identify a third-party library AND its version in the decompiled code (an "
    "okhttp3 Version string, a *.version/*.properties file under META-INF/, a BuildConfig). ecosystem "
    "is usually 'Maven'; name is the Maven coordinate 'group:artifact' (e.g. 'com.squareup.okhttp3:okhttp').",
    {"ecosystem": str, "name": str, "version": str},
)
async def check_cves(args: dict) -> dict:
    query = {"package": {"ecosystem": args["ecosystem"], "name": args["name"]}, "version": args["version"]}
    try:
        req = urllib.request.Request(
            "https://api.osv.dev/v1/query", data=json.dumps(query).encode(),
            headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=20) as r:
            vulns = json.load(r).get("vulns", [])
    except Exception as e:  # network/DB hiccup: tell the agent, don't crash the run
        return {"content": [{"type": "text", "text": f"OSV lookup failed: {e}"}], "is_error": True}

    label = f"{args['name']}@{args['version']}"
    if not vulns:
        return {"content": [{"type": "text", "text": f"No known vulnerabilities for {label}."}]}
    lines = [f"{len(vulns)} known vulnerabilit{'y' if len(vulns) == 1 else 'ies'} for {label}:"]
    for v in vulns:
        sev = next((s.get("score", "") for s in v.get("severity", [])), "")
        fixed = _fixed_versions(v)
        lines.append(f"- {v['id']}: {v.get('summary', '(no summary)')}"
                     + (f" [CVSS {sev}]" if sev else "") + (f"; fixed in {fixed}" if fixed else ""))
    return {"content": [{"type": "text", "text": "\n".join(lines)}]}


SERVER = create_sdk_mcp_server("vulndb", tools=[check_cves])
