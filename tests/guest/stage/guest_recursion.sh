# Staging for tests/guest_recursion.rs (bn-1jih), sourced by runner.sh with its put, copy, die, $HERE, $R and
# $D: the busy Go program (tests/guest/go/busy.go), built here with the host's Go and CGO_ENABLED=0, at
# /usr/bin/playpen-go-busy; a resolver configuration that names the test's DNS server on 10.9.9.9; and the
# host's C toolchain for the build workload, as tests/guest/stage/guest_sensor_bench.sh stages it.
command -v go > /dev/null || die "guest_recursion needs Go on the host to build tests/guest/go/busy.go"
mkdir -- "$D/go" || die "cannot make $D/go"
put "$HERE/go/busy.go" "$D/go/busy.go"
(cd "$D/go" && CGO_ENABLED=0 GOTOOLCHAIN=local GOFLAGS=-trimpath GO111MODULE=off go build -o busy busy.go) ||
	die "guest_recursion: building tests/guest/go/busy.go failed"
put "$D/go/busy" "$R/usr/bin/playpen-go-busy"
printf 'nameserver 10.9.9.9\noptions timeout:2 attempts:1\n' > "$R/etc/resolv.conf"
printf 'hosts: files dns\n' > "$R/etc/nsswitch.conf"
printf '127.0.0.1 localhost\n::1 localhost\n' > "$R/etc/hosts"

# have FILE: copy a host file to the same path in the root unless it is there already.
have() {
	[ -e "$R$1" ] || [ -L "$R$1" ] && return 0
	mkdir -p -- "$R$(dirname -- "$1")"
	put "$1" "$R$1"
}
gcc_dir=$(dirname -- "$(gcc -print-prog-name=cc1)")
case $gcc_dir in /usr/lib/gcc/*) ;; *) die "guest_recursion: cc1 is not under /usr/lib/gcc: $gcc_dir" ;; esac
copy /usr/bin/make /usr/bin/gcc /usr/bin/as /usr/bin/ld "$gcc_dir/cc1" "$gcc_dir/collect2" "$gcc_dir/lto-wrapper" \
	"$gcc_dir/liblto_plugin.so"
for f in crtbegin.o crtbeginS.o crtend.o crtendS.o libgcc.a libgcc_eh.a libgcc_s.so libgcc_s_asneeded.so \
	libatomic.so libatomic_asneeded.so libatomic.a libatomic_asneeded.a; do
	have "$gcc_dir/$f"
done
cp -r -- "$gcc_dir/include" "$R$gcc_dir/include"
for f in crt1.o crti.o crtn.o Scrt1.o libc.so libc_nonshared.a libc.so.6 libm.so libm.so.6 libmvec.so.1 \
	libgcc_s.so.1 libatomic.so.1 ld-linux-x86-64.so.2; do
	have "/usr/lib/$f"
done
printf '#include <stdio.h>\n#include <stdlib.h>\n#include <string.h>\n#include <math.h>\nint main(void) { return 0; }\n' > "$D/bench-probe.c"
gcc -O2 -M "$D/bench-probe.c" > "$D/bench-probe.d" || die "guest_recursion: gcc -M of the probe failed"
for h in $(tr ' \\' '\n\n' < "$D/bench-probe.d" | grep '^/usr/include/' | sort -u); do
	have "$h"
done
[ -d "$R/usr/include/bits" ] || mkdir -p -- "$R/usr/include/bits"
cp -rn -- /usr/include/bits/. "$R/usr/include/bits/"
