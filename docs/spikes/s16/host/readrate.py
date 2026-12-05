"""S16 (bn-3ccv): the host baseline for the guest's block read. Reads FILE in 1 MiB pieces, as the guest reads
/dev/vda, and prints "HOSTREAD bytes seconds". Usage: python3 -I readrate.py FILE"""
import sys
import time

t = time.monotonic()
total = 0
with open(sys.argv[1], "rb", buffering=0) as f:
    while True:
        b = f.read(1 << 20)
        if not b:
            break
        total += len(b)
print(f"HOSTREAD {total} {time.monotonic() - t:.3f}")
