"""Checks of package/default/props.conf that need no Splunk. Both settings fix a bug that was
reproduced in a real Splunk (docs/known-issues.md, items 8 and 9). Do not remove them."""
import configparser
import sys
from pathlib import Path

PROPS = Path(__file__).resolve().parent.parent / "package" / "default" / "props.conf"
cp = configparser.RawConfigParser(delimiters=("=",), comment_prefixes=("#",), strict=True)
cp.optionxform = str
cp.read(PROPS, encoding="utf-8")
portal = cp["source::radware:cwaap:audit:portal"]
checks = [
    ("portal events keep the time set by the collector", portal.get("DATETIME_CONFIG") == "NONE"),
    ("activity is filled for portal events beside add-on 7857", portal.get("EVAL-activity") == "action"),
]
for name, ok in checks:
    print(("PASS  " if ok else "FAIL  ") + name)
print(f"\n{sum(ok for _, ok in checks)}/{len(checks)} checks passed")
sys.exit(0 if all(ok for _, ok in checks) else 1)
