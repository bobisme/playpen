#!/usr/bin/env bash
# Run root-needing integration tests as root in a disposable KVM guest (bn-2yrb).
#
# Usage: tests/guest/run.sh TARGET... [-- LIBTEST-ARGS...]
#
# Each TARGET names a test target tests/TARGET.rs whose name begins with guest_ and whose tests are
# all #[ignore]d (a plain `cargo test` on the host lists them as ignored). This runs
# `cargo test --offline --test TARGET...` with runner.sh as cargo's runner, so cargo builds the
# targets and runner.sh boots one guest per target: the host's kernel image, KVM, no network device,
# no host share, a read-only root disk holding the test binary, a results disk read back with
# debugfs. The tests run with --include-ignored as root in the guest, and cargo reports their
# outcome as for any other test. The guest's rules are in runner.sh and verify.sh.
#
# Environment (all optional):
#   PLAYPEN_GUEST_SCRATCH  base directory for run directories (default /var/tmp/playpen-guest-UID)
#   PLAYPEN_GUEST_KERNEL   kernel image (default /boot/vmlinuz-linux)
#   PLAYPEN_GUEST_APPARMOR 1 adds apparmor to the guest's LSM list
#   PLAYPEN_GUEST_LSM      the guest's whole LSM list instead (lsm=), e.g. one without bpf; not with
#                          PLAYPEN_GUEST_APPARMOR
#   PLAYPEN_GUEST_ALLOW_SKIP 1 reports the tests as ignored, instead of failing, when the guest cannot
#                          boot (no KVM, no kernel image, a missing tool)
#   PLAYPEN_GUEST_SERIAL_MAX bytes of serial console kept (default 8 MiB); more fails the run
#   PLAYPEN_GUEST_WAIT     seconds to wait for a free host before refusing (default 900)
#   PLAYPEN_GUEST_MAX      guests at once on this host, 1 to 99 (default 1); each needs 8 GiB more
#                          available memory than the 40 GiB the first needs, and a scratch base of its own
#   PLAYPEN_RACE_ATTEMPTS  read when cargo builds the targets, not by the runner: caps the attempts of
#                          guest_origin's race loops, which then print "race attempts N (reduced; full
#                          count before merge)"; leave it unset for the run before review and merge
#   PLAYPEN_GUEST_TIMEOUT  seconds the guest may run (default 1800)
#   PLAYPEN_GUEST_KEEP_DAYS days a start keeps the disks of an ended run that kept them (a failed run,
#                          a failed read-back) before it clears them (default 7; 0 to 99999)
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
usage() {
	echo "usage: tests/guest/run.sh TARGET... [-- LIBTEST-ARGS...]; each TARGET is guest_NAME" >&2
	exit 2
}
case $HERE in *[[:space:]]*) echo "run.sh: the path $HERE holds white space; cargo splits runner paths on it" >&2; exit 2 ;; esac
targets=()
while [ $# -gt 0 ] && [ "$1" != -- ]; do
	case $1 in
	guest_*) case $1 in *[!a-z0-9_]*) usage ;; esac; targets+=(--test "$1") ;;
	*) usage ;;
	esac
	shift
done
[ ${#targets[@]} -gt 0 ] || usage
triple=$(rustc -vV | sed -n 's/^host: //p')
[ -n "$triple" ] || { echo "run.sh: cannot read the host triple from rustc -vV" >&2; exit 2; }
var=CARGO_TARGET_$(printf '%s' "$triple" | tr 'a-z.-' 'A-Z__')_RUNNER
export "$var=$HERE/runner.sh"
cd "$HERE/../.."
exec cargo test --offline "${targets[@]}" "$@"
