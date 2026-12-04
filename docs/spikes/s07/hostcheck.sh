#!/usr/bin/env bash
# Host-side ground truth after the guest powered off: read the work, eio and tiny disks with debugfs
# (no mount), compare each test file, mode, owner, time and attribute with what the test meant to
# leave, print one line per check, and exit 1 if any check failed.
set -uo pipefail
D=${S07_DIR:?set S07_DIR}
W=$D/work.img
fails=0
check() { # NAME GOT WANT
	if [ "$2" = "$3" ]; then printf 'ok    %-22s %s\n' "$1" "$2"
	else printf 'FAIL  %-22s got %s want %s\n' "$1" "$2" "$3"; fails=$((fails + 1)); fi
}
h() { debugfs -R "cat $2" "$1" 2>/dev/null | sha256sum | cut -c1-16; }
py() { python3 -c "import hashlib; print(hashlib.sha256($1).hexdigest()[:16])"; }
stat_field() { debugfs -R "stat $2" "$1" 2>/dev/null | sed -n "s/.*$3 *\([^ ]*\).*/\1/p" | head -1; }

ORIG=$(py "b'ORIGINAL-CONTENT'")
S07=$(py "b'S07-CONTENT-0123'")
for f in w_raw w_libc w_writev w_pwritev2 w_compat splice sendfile cfr iouring_inline iouring_async posix_aio kaio; do
	check "$f" "$(h "$W" /$f)" "$S07"
done
for f in w_raw_ebadf w_raw_efault cfr_ebadf iouring_ebadf iouring_efault posix_aio_ebadf kaio_ebadf mmap_private \
	xp_vmsplice_ebadf dio_write_einval dio_kaio_einval dio_iouring_einval link link_eperm chown chown_eperm utimes \
	utimes_eperm removexattr removexattr_enodata setxattr setxattr_eexist chmod chmod_eperm rename.new rename_eperm \
	unlink_eperm; do
	check "$f" "$(h "$W" /$f)" "$ORIG"
done
check w_partial_fsize "$(h "$W" /w_partial_fsize)" "$(py "b'S07-CONTEN'")"
check w_writev_partial "$(h "$W" /w_writev_partial)" "$(py "b'S07-CONT'")"
check w_efbig "$(h "$W" /w_efbig)" "$(py "b'0123456789'")"
check w_partial_fault "$(h "$W" /w_partial_fault)" "$(py "b'P'*4096")"
check truncate "$(h "$W" /truncate)" "$(py "b'ORIGI'")"
check ftruncate "$(h "$W" /ftruncate)" "$(py "b'ORIGI'")"
check open_trunc "$(h "$W" /open_trunc)" "$(py "b''")"
check mmap_msync "$(h "$W" /mmap_msync)" "$(py "b'AAAA'+b'Z'*96+b'BBBB'+b'Z'*3992+b'CCCC'+b'Z'*4092")"
check mmap_nomsync "$(h "$W" /mmap_nomsync)" "$(py "b'AAAA'+b'Z'*96+b'BBBB'+b'Z'*3992+b'CCCC'+b'Z'*4092")"
check fallocate "$(h "$W" /fallocate)" "$(py "b'ORIGINAL-CONTENT'+b'\0'*8176")"
check fallocate_punch "$(h "$W" /fallocate_punch)" "$(py "b'\0'*4096+b'Q'*4096")"
check dio_write "$(h "$W" /dio_write)" "$(py "b'D'*4096")"
check dio_kaio "$(h "$W" /dio_kaio)" "$(py "b'K'*4096")"
check dio_iouring "$(h "$W" /dio_iouring)" "$(py "b'U'*4096")"
check mprot_shared "$(h "$W" /mprot_shared)" "$(py "b'MPROTECT-SHARED!'+b'\0'*8176")"
check mprot_deny "$(h "$W" /mprot_deny)" "$(py "b'ORIGINAL-CONTENT'+b'\0'*7761")"
check mprot_rdonly "$(h "$W" /mprot_rdonly)" "$ORIG"
check mprot_private "$(h "$W" /mprot_private)" "$(py "b'ORIGINAL-CONTENT'+b'\0'*8176")"

ls_root=$(debugfs -R "ls -l /" "$W" 2>/dev/null)
entry() { awk -v n="$1" '$NF == n {print $1, $2, $4, $5}' <<< "$ls_root"; }
check unlink-gone "$(entry unlink)" ""
check rename-moved "$(entry rename)" ""
check chmod-mode "$(entry chmod | cut -d' ' -f2)" "100640"
check chmod_eperm-mode "$(entry chmod_eperm | cut -d' ' -f2)" "100600"
check link-same-inode "$(entry link.lnk | cut -d' ' -f1)" "$(entry link | cut -d' ' -f1)"
check link_eperm-absent "$(entry link_eperm.lnk)" ""
check symlink-mode "$(entry symlink | cut -d' ' -f2)" "120777"
check symlink-dest "$(debugfs -R 'stat /symlink' "$W" 2>/dev/null | sed -n 's/.*Fast link dest: "\(.*\)"/\1/p')" "/work/secret"
check mknod-fifo "$(entry mknod | cut -d' ' -f2)" "10644"
check mkdir-dir "$(entry mkdir | cut -d' ' -f2)" "40755"
check chown-owner "$(entry chown | cut -d' ' -f3,4)" "1000 1000"
check chown_eperm-owner "$(entry chown_eperm | cut -d' ' -f3,4)" "0 0"
check imm-dir-empty "$(debugfs -R 'ls /imm' "$W" 2>/dev/null | tr -s ' \n' ' ' | sed 's/([0-9]*)//g; s/ [0-9]* / /g' | tr -s ' ' | sed 's/^ //; s/ $//')" ". .."
check utimes-mtime "$(stat_field "$W" /utimes 'mtime:')" "0x3b9aca00:00000000"
ut=$(stat_field "$W" /utimes_eperm 'mtime:')
check utimes_eperm-mtime-changed "$([ "$ut" != "0x3b9aca00:00000000" ] && [ -n "$ut" ] && echo kept || echo "$ut")" "kept"
xa() { debugfs -R "ea_list $1" "$W" 2>/dev/null | grep -v '^Extended attributes:' | tr -s ' \n' ' ' | sed 's/^ //; s/ $//'; }
check setxattr-attr "$(xa /setxattr)" 'user.s07 (2) = "v1"'
check setxattr_eexist-attr "$(xa /setxattr_eexist)" 'user.s07 (2) = "v1"'
check removexattr-attr "$(xa /removexattr)" ""
check removexattr_enodata-attr "$(xa /removexattr_enodata)" 'user.keep (1) = "k"'
check overlay-lower "$(debugfs -R "cat /ovl/lower/f" "$W" 2>/dev/null)" "LOWER-CONTENT"

check eio-victim-unchanged "$(h "$D/eio.img" /victim)" "$(py "b'V'*8192")"
check eio-okfile "$(h "$D/eio.img" /okfile)" "$(py "b'O'*4096")"
check eio-fsA "$(h "$D/eio.img" /fsA)" "$(py "b'F'*4096")"
check tiny-disk-empty "$(debugfs -R 'ls -l /' "$D/tiny.img" 2>/dev/null | awk 'NF {print $NF}' | tr '\n' ' ')" ". .. lost+found "

echo "hostcheck: $fails failed"
[ "$fails" -eq 0 ]
