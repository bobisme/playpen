#!/usr/bin/env bash
# Exit criterion 3 of S05 (bn-q77e): look for a switch in playpen's production build that turns off or widens an
# enforcement control, and check that the S05 widenings exist only under docs/spikes/s05. Usage, from the
# repository root: bypass-check.sh [PLAYPEN]. PLAYPEN is a release build of this tree (default
# target/release/playpen). Prints every command and its output; the judgment is in README.md and plan §14.16.
set -uo pipefail
ROOT=$(git rev-parse --show-toplevel)
cd "$ROOT" || exit 2
BIN=${1:-target/release/playpen}
run() { printf '\n$ %s\n' "$*"; "$@"; printf '[exit %d]\n' "$?"; }
echo "tree: $(git rev-parse HEAD) $(git status --porcelain -- src build.rs Cargo.toml | wc -l) changed files under src, build.rs, Cargo.toml"

echo; echo "== Cargo features (none means no feature can change the build)"
printf '\n$ cargo metadata --offline --no-deps --format-version 1 | (name, features of each package)\n'
cargo metadata --offline --no-deps --format-version 1 --manifest-path Cargo.toml --color never |
	python3 -c 'import json,sys; [print(p["name"], "features:", p["features"]) for p in json.load(sys.stdin)["packages"]]'
run grep -n -A3 '^\[features\]' Cargo.toml

echo; echo "== cfg conditions in src and build.rs (counted)"
run sh -c "grep -rhoE 'cfg!?\\((not\\()?(all\\()?[a-z_]+[^)]*\\)' src build.rs | sort | uniq -c"
echo; echo "== check-cfg declared in Cargo.toml"
run grep -n 'check-cfg' Cargo.toml

echo; echo "== environment variables read in src (every read; the PLAYPEN_ ones by name)"
run sh -c "grep -rnE 'env::var(_os)?\\(|env::vars' src | grep -v 'temp_dir()'"
run sh -c "grep -rhoE '\"PLAYPEN_[A-Z_]+\"' src | sort | uniq -c"
echo; echo "== the PLAYPEN_TEST_ hooks: their definitions and comments"
for v in PLAYPEN_TEST_OPEN_DIR PLAYPEN_TEST_STOP_WITNESS PLAYPEN_TEST_REFUSE_WITNESS_KILL PLAYPEN_TEST_STOP_BEFORE_LAUNCH PLAYPEN_TEST_BROKER_LEDGER_GATE; do
	run grep -rn -B6 "\"$v\"" src
done

echo; echo "== the CLI: every long option of every command"
run "$BIN" --version
for c in "" doctor plan run rules policy-test compare suggest resolve qualify help version cleanup; do
	# shellcheck disable=SC2086
	printf '\n$ %s %s --help | long options\n' "$BIN" "$c"
	"$BIN" $c --help | grep -oE -- '--[a-z][a-z0-9-]+' | sort -u | tr '\n' ' '
	echo
done
echo; echo "== option names that suggest turning a control off"
for c in "" doctor plan run rules policy-test compare suggest resolve qualify help version cleanup; do
	# shellcheck disable=SC2086
	"$BIN" $c --help
done | grep -oiE -- '--[a-z0-9-]*(disable|bypass|insecure|unsafe|unconfined|no-landlock|no-seccomp|no-sandbox|skip|permissive|allow-all|unrestricted|trust|without|ignore|force|dangerous|off)[a-z0-9-]*' | sort | uniq -c
echo "[end of matches]"

echo; echo "== the S05 widenings and test hooks only in spike code"
run sh -c "grep -rnE 'S05_|notarget|S05_PLANT|inject\\.bpf' src build.rs Cargo.toml tests 2>&1 | head; echo matches: \$(grep -rlE 'S05_|notarget|inject\\.bpf' src build.rs Cargo.toml tests | wc -l)"
run sh -c "grep -rlE 'S05_BROKER|S05_PLANT|S05_LL_WRITE' docs/spikes/s05 | sort"
