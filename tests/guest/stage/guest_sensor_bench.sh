# Staging for tests/guest_sensor_bench.rs (bn-30fg), sourced by runner.sh with its put, copy, die, $R, $D
# and $kernel. Puts the static release binary at /etc/guest/playpen-release, as for guest_service (its
# staging script does that, with the same freshness check), and the host's C toolchain for the build
# workload: make, gcc with cc1, as and ld, the start files and libraries a link of -lm needs, and the
# headers the generated sources include. The sources themselves are written by the test in the guest.
# shellcheck source=guest_service.sh
. "$HERE/stage/guest_service.sh"

# have FILE: copy a host file to the same path in the root unless it is there already.
have() {
	[ -e "$R$1" ] || [ -L "$R$1" ] && return 0
	mkdir -p -- "$R$(dirname -- "$1")"
	put "$1" "$R$1"
}
gcc_dir=$(dirname -- "$(gcc -print-prog-name=cc1)")
case $gcc_dir in /usr/lib/gcc/*) ;; *) die "guest_sensor_bench: cc1 is not under /usr/lib/gcc: $gcc_dir" ;; esac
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
# The headers of the generated sources: what gcc -M lists for them, and bits/ whole.
printf '#include <stdio.h>\n#include <stdlib.h>\n#include <string.h>\n#include <math.h>\nint main(void) { return 0; }\n' > "$D/bench-probe.c"
gcc -O2 -M "$D/bench-probe.c" > "$D/bench-probe.d" || die "guest_sensor_bench: gcc -M of the probe failed"
for h in $(tr ' \\' '\n\n' < "$D/bench-probe.d" | grep '^/usr/include/' | sort -u); do
	have "$h"
done
[ -d "$R/usr/include/bits" ] || mkdir -p -- "$R/usr/include/bits"
cp -rn -- /usr/include/bits/. "$R/usr/include/bits/"
