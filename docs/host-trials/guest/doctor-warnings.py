# Prints NAME=WARNINGS for workload-root.sh from `playpen doctor --format
# json` (bn-3r94): the names of doctor's warnings, each marked when its
# detail names the command that unloads the test-only profile, or "none".
# Usage: python3 -I doctor-warnings.py DOCTOR_JSON NAME
import json
import sys

UNLOAD = "echo -n playpen-qualify | sudo tee /sys/kernel/security/apparmor/.remove"
with open(sys.argv[1]) as f:
    warnings = json.load(f)["warnings"]
names = [
    w["name"] + (" (names the unload command)" if UNLOAD in w["detail"] else "")
    for w in warnings
]
print(f"{sys.argv[2]}={'; '.join(names) or 'none'}")
