"""Detect what this static Java analysis can and cannot see: the app's framework (Flutter, React
Native, Xamarin, Unity, Cordova), bundled native libraries, and whether the app is obfuscated.
Turns a silent blind spot — e.g. a Flutter app whose logic never decompiles to Java — into an
explicit caveat on the report, so "no findings" is never mistaken for "clean"."""
from pathlib import Path

from decompile import app_source_dir

_SO_MARKERS = {"libflutter.so": "Flutter", "libapp.so": "Flutter",
               "libhermes.so": "React Native", "libjsc.so": "React Native",
               "libmonodroid.so": "Xamarin", "libxamarin-app.so": "Xamarin",
               "libunity.so": "Unity", "libil2cpp.so": "Unity"}
_LOGIC = {"Flutter": "Dart compiled into libapp.so (native)",
          "React Native": "JavaScript in assets/index.android.bundle (Hermes/JSC)",
          "Xamarin": ".NET assemblies (assemblies/*.dll)",
          "Unity": "IL2CPP native code (libil2cpp.so)",
          "Cordova/Ionic": "web code under assets/www/"}


def detect(app_dir: Path) -> dict:
    apk = app_dir / "apktool"
    so_files = sorted({p.name for p in (apk / "lib").rglob("*.so")}) if (apk / "lib").exists() else []
    frameworks = {_SO_MARKERS[s] for s in so_files if s in _SO_MARKERS}

    assets = apk / "assets"
    if assets.exists():
        if (assets / "flutter_assets").exists():
            frameworks.add("Flutter")
        if (assets / "index.android.bundle").exists():
            frameworks.add("React Native")
        if (assets / "www").exists():
            frameworks.add("Cordova/Ionic")
    jadx_src = app_dir / "jadx" / "sources"
    if (jadx_src / "io" / "flutter").exists():
        frameworks.add("Flutter")
    if (jadx_src / "com" / "facebook" / "react").exists():
        frameworks.add("React Native")

    # Obfuscation heuristic: a high share of 1–2 character class names in the app's own package.
    src = app_source_dir(app_dir)
    javas = list(src.rglob("*.java"))
    short = sum(1 for p in javas if len(p.stem) <= 2)
    ratio = round(short / len(javas), 2) if javas else 0.0
    obfuscated = len(javas) >= 20 and ratio >= 0.3

    caveats = []
    for fw in sorted(frameworks):
        caveats.append(f"This is a {fw} app — its core logic lives in {_LOGIC.get(fw, 'non-Java code')}, which "
                       "this static Java analysis does not decompile. Findings cover the Android/Java layer only.")
    if so_files and not frameworks:
        caveats.append(f"The app ships {len(so_files)} native library file(s) (.so); native code is not analyzed here.")
    if obfuscated:
        caveats.append(f"The app appears obfuscated ({int(ratio * 100)}% of its classes have 1–2 character names); "
                       "renamed symbols reduce the depth and confidence of static analysis.")
    return {"frameworks": sorted(frameworks), "native_libs": so_files,
            "obfuscated": obfuscated, "obfuscation_ratio": ratio, "caveats": caveats}


if __name__ == "__main__":
    import json
    import sys
    print(json.dumps(detect(Path(sys.argv[1])), indent=2))
