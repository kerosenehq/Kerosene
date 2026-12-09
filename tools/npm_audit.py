"""npm audit for web/, failing on any advisory of moderate severity or
above that is not on the allowlist below. npm itself cannot ignore one
advisory, so `npm audit --audit-level=moderate` alone would block on an
advisory with no fixed release.

Each allowed advisory needs a reason and a date to look again; once a fix
ships, remove the entry and upgrade.
"""

import json
import subprocess
import sys

# Entries: "GHSA-…",  # what, why it does not reach users, review date
ALLOWED: set[str] = set()
LEVELS = {"info": 0, "low": 1, "moderate": 2, "high": 3, "critical": 4}

out = subprocess.run(
    ["npm", "--prefix", "web", "audit", "--json"], capture_output=True, text=True
).stdout
report = json.loads(out)
if "vulnerabilities" not in report:
    sys.exit(f"npm audit failed: {out[:500]}")

blocking, allowed = [], set()
for name, vuln in report["vulnerabilities"].items():
    for via in vuln["via"]:
        if isinstance(via, str):
            continue  # depends on another vulnerable package, listed itself
        ghsa = via["url"].rsplit("/", 1)[-1]
        if ghsa in ALLOWED:
            allowed.add(ghsa)
        elif LEVELS.get(via["severity"], 4) >= LEVELS["moderate"]:
            blocking.append(f"{name}: {via['severity']} {ghsa} {via['title']}")

for ghsa in sorted(ALLOWED - allowed):
    print(f"note: allowlisted {ghsa} no longer reported; remove it from tools/npm_audit.py")
for ghsa in sorted(allowed):
    print(f"allowed: {ghsa}")
if blocking:
    print("\n".join(blocking))
    sys.exit(1)
print("npm audit: no blocking advisories")
