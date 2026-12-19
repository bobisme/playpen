# Staging for tests/guest_lifecycle.rs (bn-24co), sourced by runner.sh: a guest that boots systemd
# (systemd.sh), and the static release binary at /etc/guest/playpen-release, the "new version" an
# upgrade installs over the debug binary. It must be newer than every file it is built from (src/,
# build/, build.rs, Cargo.toml, Cargo.lock, tests/observed_qualify.rs); build it with
# `cargo build --offline --release --target x86_64-unknown-linux-musl`. It is static, so it is put
# without the library closure copy adds.
# shellcheck source=tests/guest/stage/systemd.sh
. "$HERE/stage/systemd.sh"
# The repairs uninstall's refusals name are done with install(1), and a FIFO is made in the journal
# directory with mkfifo(1).
for f in /usr/bin/install /usr/bin/mkfifo; do
	[ -e "$R$f" ] || copy "$f"
done
top=$(cd "$HERE/../.." && pwd)
# The target directory runner.sh found (CARGO_TARGET_DIR), else the tree's (independent review N3).
rel=${target:-$top/target}/x86_64-unknown-linux-musl/release/playpen
[ -f "$rel" ] && [ -x "$rel" ] ||
	die "guest_lifecycle needs the static release binary $rel; build it: cargo build --offline --release --target x86_64-unknown-linux-musl"
# build.rs hashes tests/observed_qualify.rs into the binary (PLAYPEN_QUALIFY_SUITE_ID).
# All of them, then the first three: find | head -3 fails under pipefail (and set -e ends the run, with
# no word) once find writes more than head reads (bn-9g2v).
newer=$(find "$top/src" "$top/build" "$top/build.rs" "$top/Cargo.toml" "$top/Cargo.lock" "$top/packaging/systemd" "$top/tests/observed_qualify.rs" -newer "$rel" -type f)
[ -z "$newer" ] || die "the release binary $rel is older than its sources ($(head -3 <<< "$newer" | tr '\n' ' ')); build it again"
put "$rel" "$R/etc/guest/playpen-release"
chmod 755 "$R/etc/guest/playpen-release"
