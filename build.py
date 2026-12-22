"""Build, clean, package and inspect the Radware CWAAP Audit Log Collector (UCC).

Usage (from this directory):
    <python> build.py [--skip-inspect]

Requires a Python 3.12 virtualenv that holds ucc-gen 6.6.0 and splunk-appinspect
(.venv next to this file, or set UCC_VENV). See README.md.
"""
import glob
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
VENV = Path(os.environ.get("UCC_VENV") or HERE / ".venv")
SCRIPTS = VENV / ("Scripts" if os.name == "nt" else "bin")
UCC_GEN = SCRIPTS / ("ucc-gen.exe" if os.name == "nt" else "ucc-gen")
APPINSPECT = SCRIPTS / ("splunk-appinspect.exe" if os.name == "nt" else "splunk-appinspect")
PY_BIN = os.environ.get("UCC_PYTHON") or str(SCRIPTS / ("python.exe" if os.name == "nt" else "python"))
APP = json.loads((HERE / "globalConfig.json").read_text(encoding="utf-8"))["meta"]["name"]


def run(cmd, **kw):
    print("+", " ".join(str(c) for c in cmd), flush=True)
    return subprocess.run([str(c) for c in cmd], check=True, **kw)


def main():
    version = json.loads((HERE / "globalConfig.json").read_text(encoding="utf-8"))["meta"]["version"]
    out = HERE / os.environ.get("UCC_OUT", "output")
    dist = HERE / "dist"
    shutil.rmtree(out, ignore_errors=True)
    shutil.rmtree(dist, ignore_errors=True)
    dist.mkdir()

    # pip-constraint.txt keeps pip at 25.2 (ucc-gen 6.6.0 upgrades pip first and fails with pip 26)
    # and pins the libraries to the versions shipped in 1.0.0
    os.environ.setdefault("PIP_CONSTRAINT", str(HERE / "pip-constraint.txt"))

    # 1. build (force the pure-Python charset_normalizer build instead of platform wheels)
    run([UCC_GEN, "build", "--source", "package", "--config", "globalConfig.json",
         "--ta-version", version, "--python-binary-name", PY_BIN,
         "--pip-custom-flag=--no-binary=charset_normalizer", "--overwrite", "-o", str(out.name)], cwd=HERE)

    # 2. clean what pip and imports leave behind that Splunk packaging rules reject
    app = out / APP
    removed = []
    for p in list(app.rglob("__pycache__")):
        shutil.rmtree(p, ignore_errors=True); removed.append(str(p.relative_to(app)))
    for p in list(app.rglob("*.pyc")):
        p.unlink(); removed.append(str(p.relative_to(app)))
    for sub in ("lib/bin", "lib/Scripts"):
        p = app / sub
        if p.exists():
            shutil.rmtree(p); removed.append(sub)
    binaries = [str(p.relative_to(app)) for p in app.rglob("*") if p.suffix.lower() in (".pyd", ".so", ".dll", ".exe", ".dylib")]
    print(f"cleaned: {len(removed)} paths; remaining platform binaries: {binaries or 'none'}")

    # 3. package
    run([UCC_GEN, "package", "--path", str(app), "-o", str(dist)], cwd=HERE)
    pkg = glob.glob(str(dist / "*.tar.gz"))[0]
    print(f"package: {pkg} ({os.path.getsize(pkg)/1e6:.1f} MB)")

    # 4. AppInspect
    if "--skip-inspect" in sys.argv:
        return
    for tag, extra in (("precert", []), ("cloud", ["--included-tags", "cloud"])):
        report = dist / f"appinspect-{tag}.json"
        subprocess.run([str(APPINSPECT), "inspect", pkg, "--mode", "precert", *extra,
                        "--output-file", str(report)], cwd=HERE,
                       stdout=open(dist / f"appinspect-{tag}.txt", "w"), stderr=subprocess.STDOUT)
        d = json.loads(report.read_text(encoding="utf-8"))
        s = d["summary"]
        print(f"\n=== AppInspect {tag}: failure={s.get('failure')} error={s.get('error')} "
              f"future_failure={s.get('future_failure')} warning={s.get('warning')} success={s.get('success')}")
        for rep in d["reports"]:
            for g in rep["groups"]:
                for c in g["checks"]:
                    if c["result"] in ("failure", "error", "future_failure", "manual_check"):
                        msgs = [(m.get("message") or "").replace("\n", " ")[:200] for m in c.get("messages", [])]
                        print(f"  [{c['result'].upper()}] {c['name']}")
                        for m in msgs[:3]:
                            print("      -", m)


if __name__ == "__main__":
    main()
