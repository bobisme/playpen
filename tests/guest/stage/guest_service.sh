# Staging for tests/guest_service.rs (bn-2mgw), sourced by runner.sh with its put, copy, die, $R, $D
# and $kernel. Puts the static release binary, target/x86_64-unknown-linux-musl/release/playpen, at
# /etc/guest/playpen-release, so the test can start the binary a release ships as the service. It must
# be newer than every file it is built from (src/, build/, build.rs, Cargo.toml, Cargo.lock); build it
# with `cargo build --offline --release --target x86_64-unknown-linux-musl`. It is static, so it is put
# without the library closure copy adds.
top=$(cd "$HERE/../.." && pwd)
rel=$top/target/x86_64-unknown-linux-musl/release/playpen
[ -f "$rel" ] && [ -x "$rel" ] ||
	die "guest_service needs the static release binary $rel; build it: cargo build --offline --release --target x86_64-unknown-linux-musl"
newer=$(find "$top/src" "$top/build" "$top/build.rs" "$top/Cargo.toml" "$top/Cargo.lock" -newer "$rel" -type f | head -3)
[ -z "$newer" ] || die "the release binary $rel is older than its sources ($(tr '\n' ' ' <<< "$newer")); build it again"
put "$rel" "$R/etc/guest/playpen-release"
chmod 755 "$R/etc/guest/playpen-release"
