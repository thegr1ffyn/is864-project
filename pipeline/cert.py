"""Deterministic APK signing analysis: debug certificate, weak signature algorithm, and v1-only
(Janus, CVE-2017-13156) signing. Uses keytool on the kept APK and returns report-ready findings.
Skipped when app.apk is not kept (e.g. a pre-decompiled fixture)."""
import re
import subprocess
from pathlib import Path


def analyze(app_dir: Path) -> list[dict]:
    apk = app_dir / "app.apk"
    if not apk.exists():
        return []
    try:
        cert = subprocess.run(["keytool", "-printcert", "-jarfile", str(apk)],
                              capture_output=True, text=True, timeout=90).stdout
    except Exception:
        return []
    if not cert.strip():
        return []

    owner = (re.search(r"Owner:\s*(.+)", cert) or [None, ""])[1].strip()
    algo = (re.search(r"Signature algorithm name:\s*(.+)", cert) or [None, ""])[1].strip()
    findings = []

    if re.search(r"CN=Android Debug|Android Debug", cert):
        findings.append({
            "id": "SIGN-1", "title": "App signed with a debug certificate", "severity": "High",
            "cvss_score": "7.4", "masvs_id": "MASVS-RESILIENCE-1", "file": "app.apk", "confirmed": True,
            "source": "APK signing analysis (keytool)", "evidence": f"Owner: {owner}",
            "description": "The APK is signed with the Android debug certificate (CN=Android Debug), the "
                           "auto-generated key every SDK ships. It is public and identical across machines, so "
                           "anyone can forge an update that Android accepts as the same app. A release build must "
                           "be signed with a private, securely stored release key.",
            "recommendation": "Sign release builds with a protected release keystore; never ship a debug-signed APK."})

    if re.search(r"\b(MD5|SHA1)with", algo, re.I):
        findings.append({
            "id": "SIGN-2", "title": f"Weak signature algorithm ({algo})", "severity": "Medium",
            "cvss_score": "4.8", "masvs_id": "MASVS-CRYPTO-1", "file": "app.apk", "confirmed": True,
            "source": "APK signing analysis (keytool)", "evidence": f"Signature algorithm: {algo}",
            "description": f"The signing certificate uses {algo}. SHA-1 and MD5 are collision-prone and no longer "
                           "acceptable for signatures; a forged certificate could be accepted.",
            "recommendation": "Re-sign with a SHA-256 (or stronger) certificate."})

    # Janus (CVE-2017-13156): v1/JAR signing with no v2/v3 APK Signing Block lets a crafted DEX be prepended.
    has_v1 = (app_dir / "apktool" / "original" / "META-INF").exists() or bool(owner)
    try:
        v2plus = b"APK Sig Block 42" in apk.read_bytes()
    except Exception:
        v2plus = True  # can't read: don't raise a false alarm
    if has_v1 and not v2plus:
        findings.append({
            "id": "SIGN-3", "title": "v1-only signing (Janus, CVE-2017-13156)", "severity": "Medium",
            "cvss_score": "5.9", "masvs_id": "MASVS-RESILIENCE-1", "file": "app.apk", "confirmed": True,
            "source": "APK signing analysis (keytool + signing block)",
            "evidence": "v1 (JAR) signature present; no v2/v3 APK Signing Block found.",
            "description": "The app is signed only with the v1 (JAR) scheme. On Android 5.0–7.0 this allows the "
                           "Janus attack (CVE-2017-13156): an attacker prepends a malicious DEX to the APK without "
                           "breaking the signature, so a trojaned update installs as the legitimate app.",
            "recommendation": "Enable the v2/v3 APK Signature Scheme (signingConfig v2SigningEnabled/v3SigningEnabled)."})
    return findings


if __name__ == "__main__":
    import json
    import sys
    print(json.dumps(analyze(Path(sys.argv[1])), indent=2))
