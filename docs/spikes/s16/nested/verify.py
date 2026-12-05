"""S16 (bn-3ccv): judge the nested guest's serial log (group-restricted /dev/kvm). Usage: python3 -I verify.py LOG
Each line says whether what was observed matches the expectation stated for that candidate; T0, K1 and K3 are
the negatives of T1, K4 and K2. Exits 1 when any differs or the guest did not finish."""
import re
import sys

text = open(sys.argv[1], errors="replace").read().replace("\r", "")
lines = [ln for ln in text.splitlines() if ln.startswith("S16N")]
body = "\n".join(lines)


def has(pattern):
    return re.search(pattern, body, re.M) is not None


expect = [
    ("N0", "the guest's /dev/kvm is 0660 root:kvm before the trials", has(r"^S16N /dev/kvm now: 660 root:(kvm|992)$")),
    ("T0", "operator without the kvm group: open refused", has(r"^S16N T0 PROBE kvm open /dev/kvm errno=13")),
    ("T1", "operator in the kvm group: open works", has(r"^S16N T1 PROBE kvm path api=12")),
    ("K1", "subordinate-ID VMM (groups cleared): open refused, no boot",
     has(r"^S16N sub PROBE kvm open /dev/kvm errno=13") and has(r"^S16N sub boot: FAILED")),
    ("K2", "caller-mapped VMM (op's UID, groups kept) in the empty mount view: boots",
     has(r"^S16N caller PROBE kvm path api=12") and has(r"^S16N caller boot: reached guest init")),
    ("K3", "subordinate-ID VMM with an inherited /dev/kvm descriptor: the descriptor works, Firecracker opens by path and fails",
     has(r"^S16N fd PROBE kvm inherited api=12") and has(r"^S16N fd PROBE kvm open /dev/kvm errno=13") and has(r"^S16N fd boot: FAILED")),
    ("K4", "subordinate-ID VMM after root adds an ACL entry for its UID: boots",
     has(r"^S16N sub-acl PROBE kvm path api=12") and has(r"^S16N sub-acl boot: reached guest init")),
    ("K5", "subordinate-ID VMM with /dev/kvm 0666: boots",
     has(r"^S16N sub-0666 PROBE kvm path api=12") and has(r"^S16N sub-0666 boot: reached guest init")),
    ("END", "the guest finished", has(r"^S16N END")),
]
bad = 0
for cid, what, ok in expect:
    print(f"{'PASS' if ok else 'FAIL'} {cid} {what}")
    bad += not ok
print(f"nested: {len(expect)} expectations, {bad} differ")
sys.exit(1 if bad else 0)
