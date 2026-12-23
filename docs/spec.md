# playpen specification

This document describes what playpen does at this commit. Anything not built
yet is marked **planned**. The reasons behind the design and the leak
analysis are in [DESIGN.md](DESIGN.md).

## Changes since v0.1

If you used v0.1, these will be different:

- **A `--profile native` plan is `playpen.plan.v2`.** It adds a `native`
  object with the profile, the identity, the `--ro` grants and readable
  copies, the workspace, the ceilings and the `--env` names ("Previewing a
  run", section 4). Before, a native plan was v1 and its digest was the
  default profile's: it did not cover what the profile gives the command.
  Such a digest no longer starts a native run; review a new plan.
  Default-profile plans and their digests do not change.

- **Version 0.2.0 adds `--pass-broker`.** With `--pass`, the command can
  read the pass and spend from its ceilings over one Unix socket, while
  playpen writes the ledger and the witness ("The pass broker",
  section 4). With `--pass`, the command can no longer rename or remove
  the pass's directory or any directory above it (section 4.1). `playpen version --format json` has the new fields
  `capabilities` (`["pass-broker-v1"]`) and `hallpass_revision`. playpen
  now links hallpass 0.2.0 from crates.io, built from hallpass commit
  c49daca22181193d5b0299a6767336c96d3707f8. Runs without
  the option, and their plan digests, do not change.

- **A command that crashes inside leaves no core dump, where the host's
  `core_pattern` is a file name or a pipe** (such as systemd-coredump).
  Every process of the sandbox runs with a core-file limit of 1 byte, soft
  and hard, so a crash no longer hands the process's memory to the host's
  core handler (section 5, step 4). Where `core_pattern` is a coredump
  socket (`@` or `@@`), the kernel connects to it whatever the limit is:
  there, a crash can still send the command's memory to whatever listens on
  that socket, and playpen says so in a NOTE at start. It says so too when
  it cannot read `core_pattern`. There is no option to keep core dumps.

- **Host Unix sockets are unreachable by default, wherever they are.**
  v0.1 hid a fixed list (D-Bus, systemd, resolvers, container engines,
  dirmngr, PulseAudio). Now every pathname socket created outside the
  sandbox is refused (Landlock), so the session and system bus,
  `systemctl --user`, `ssh-agent`, `gpg-agent`, PulseAudio/PipeWire,
  syslog and the journal (log messages are lost), and user or group names
  served by sssd, systemd-userdb or nscd no longer work inside. Bring one
  back with `--expose PATH` (for example `--expose "$SSH_AUTH_SOCK"`);
  graphical programs need `--display`.
- **The runtime directory is private and empty.** `/run/user/UID` (and
  `XDG_RUNTIME_DIR`) is a fresh writable directory, mode 0700. Files and
  sockets the command makes there vanish with the run. The same holds for
  `/tmp/.X11-unix`, `/tmp/.ICE-unix`, `/tmp/.XIM-unix`, `/tmp/.font-unix`,
  `/tmp/tmux-UID`, `/dev/shm` and `/dev/mqueue`. `/tmp` itself is still
  the host's.
- **A new kernel requirement**: Landlock ABI 9. On older kernels `run`
  does not start; `--without-landlock` runs with the weaker mount-only
  hiding (section 4.1).
- **Standard streams that are network sockets are refused** (UDP and
  TCP, connected or not).
- **At the top level, Ctrl-Z stops the whole sandbox**, and `fg` resumes it. On kernels that
  still allow `TIOCSTI`, the default command runs in its own session without a
  controlling terminal (section 4.1, `--new-session`). A stopped run whose
  shell is killed is continued and sent SIGHUP, as a stopped job without
  playpen is (section 4.1).
- **The start line** has new clauses about host sockets, exposed paths and
  the session; **the report** has the new fields `socket_guard`,
  `exposed`, `display`, `new_session` and `private_tty`.
- **Egress ends in the firewall.** With an end time, the ruleset refuses
  all traffic but loopback from the end second on (section 6.1). When
  playpen stops the command because the approval ended or a re-read
  withdrew the pass, it closes egress in the firewall before the notice
  and SIGTERM (section 4.1). Packets refused this way are reported in the
  new field `refused_after_end` and on their own summary line. The
  ruleset has two more rules in each chain with an end time, and one
  without (section 6). `playpen rules` takes `--until`.
- **Drops are reported while the command runs.** With `--events-fd`,
  each new dropped destination gets a `denied` record within about 2
  seconds, while the command is alive; `--live-drops` also prints it on
  stderr (section 4.1). The report has the new field `live_drops`, and
  the plan has `live_drops` when the option is given. The report's
  `dropped` is read at the end, as before.
- **A port sweep no longer hides other dropped destinations.** The
  ruleset has two more sets, `dropaddr4` and `dropaddr6`, keyed by
  address and protocol without the port, and two more rules on the
  refusal path (section 6.1, item 8). A command that sends to many ports
  of one address fills the per-port drop set, but uses one entry here, so
  a later packet to another address is still named. The report's
  `dropped` has the new fields `destinations_unlisted`, `addresses`,
  `addresses_truncated`, `addresses_unlisted` and `full` (section 4.5).
  The summary lists at most 20 lines of destinations, and says how many
  packets have no port or no address in the report, and why. A `denied`
  record has the new field `record`.
- **The first refused packet can close all egress.** With
  `--on-drop cut|stop`, the ruleset closes all egress by itself at the
  first packet it drops, and with `stop` playpen also stops the command
  (section 4.1). Only with the option: the ruleset ends in `drop` instead
  of the reject, the report has `on_drop`, `egress_cut` and
  `stopped_by_drop`, the shareable report has `on_drop` and
  `stopped_by_drop`, and the plan has `on_drop`. Without it the ruleset,
  the plan and the reports are as before.
- **Under `--no-network`, a packet to another host is refused and
  counted**, as with a network. The sandbox has the discard interface
  `discard0` beside `lo` (section 5, step 6), so `--fail-on-drop`,
  `--on-drop` and `--live-drops` see such packets. Before, they failed at
  routing ("Network is unreachable") and were in no counter. With pasta,
  an address family this host has no default route for gets one into
  pasta's interface, for the same reason (step 8). When playpen cannot add
  the route, it prints a NOTE, the report has the new field `uncounted`,
  and `--fail-on-drop` says `unknown`.
- **The pass, its ledger and the report file are `/dev/null` inside the
  sandbox**, as the capture file already was. A command or tool inside
  that read the pass (`hallpass permits`, `hallpass spend`) or that wrote,
  renamed or removed a file at the `--report` path no longer can. A
  `--report` file that the command replaced is written again at the end,
  and playpen then exits 1 instead of 0. With `--pass`, a re-read stops
  the run when the pass's directory was moved or replaced (section 4.1).
  The report's `message` is set, with `outcome: "ran"`, when the report
  file was replaced.
- **The pass's directory is hidden or read-only inside, and a pass in or
  above the working directory is refused.** Unless `--hide` or the mount
  layer hides it already, the pass's directory gets an empty read-only
  tmpfs over it when it holds nothing but the pass and playpen's own
  files, and is made read-only for the command otherwise. A pass in the
  working directory, in a directory that holds it, or inside an
  `--expose` path is refused (exit 2, `nothing was run`): move the pass to
  a directory of its own, as in the README. `--pass-dir-writable` runs
  anyway, with a NOTE (section 4.1). The start line has a `pass
  directory:` clause, the report has `pass.directory`, and the plan has
  `pass_dir_writable` when the option is given.
- **VM sockets (AF_VSOCK) stay inside the sandbox.** The sandbox's
  network namespace is created in VSOCK mode `local` (section 5, step 4),
  so the command's VM sockets no longer reach the hypervisor, the
  machine's VMs or VM-socket listeners. Where the `vsock` module is not
  loaded, playpen loads it first, by creating and closing one AF_VSOCK
  socket (step 3); this is the one change to the host that playpen makes.
  A sandbox that does not get mode `local` on a kernel that has the mode
  is not run. The start line has a new last clause about VM sockets, the
  report has the new field `vsock`, and `doctor` has the new check `VM
  sockets (AF_VSOCK)`. The plan is unchanged.

## 1. Purpose and non-goals

playpen runs one command so that the command, and every process it starts,
can send network traffic only to approved literal destinations (address or
network, port range, protocol) until an optional end time. All other traffic
is dropped, counted and reported. It runs as an ordinary user on Linux.

Non-goals:

- limiting how much is sent or inspecting what is sent;
- in the default profile, confining anything except network egress
  (files, other processes, CPU). `--profile native` (section 4.1) also
  confines files, IDs, system calls, memory and tasks;
- resolving names: there is no DNS inside the sandbox. A stub on the
  sandbox's loopback answers the `--host` names, says every other name
  does not exist, and forwards nothing ("Name lookups", section 4.1). DNS
  over HTTPS or TLS is traffic like any other;
- protecting against kernel bugs, processes started outside playpen, or an
  approved destination that forwards traffic onwards.

## 2. Concepts

**Allow rule.** One approved destination: a network (a single address, or
an address with a prefix length and no host bits set), an inclusive port
range, and a protocol (`tcp` or `udp`). Type `approval::AllowRule`.

**Approval end time.** An optional moment (`--until`) after which the
approval no longer holds. Type `approval::EndsAt`. The rules and the end
time together are an `approval::Approval`. This module does not depend on
the namespace code.

**Pass.** A hallpass permission slip (a TOML file: owner, literal
destinations with protocol and ports, an approval window with a revocation
marker, ceilings; format in hallpass's `docs/PASS-FORMAT.md`). With
`--pass FILE`, module `pass` loads it with hallpass's own loader and turns
it into the same `approval::Approval` (one allow rule per destination and
port range; end time `valid_until`), plus a `pass::PassWatch` that the
supervisor uses to re-read the file while the command runs (section 4.1).
The namespace code does not know where the rules came from.

**Sandbox.** The set of namespaces the command runs in:

- a user namespace whose root is mapped to the caller (the *outer* user
  namespace), owning
- a network namespace that has `lo` and one interface managed by pasta,
  or with `--no-network` the discard interface `discard0` (section 5,
  step 6);
- a PID namespace, so the command sees only its own processes and they all
  end when it ends;
- a private mount namespace, with a fresh `/proc`, generated resolver
  files, and private directories where host sockets live (section 7);
- an IPC namespace of its own;
- a *nested* user namespace in which the command runs as the caller's own
  uid and gid with no capabilities;
- a Landlock domain that refuses connections to Unix sockets created
  outside the sandbox, except exposed ones (unless `--without-landlock`).

**Exposed path.** A host socket, or a directory of sockets, the command
may reach after all: `--expose PATH` and the display sockets of
`--display`.

**Ruleset.** The nftables table `inet playpen` loaded inside the network
namespace (section 6). `playpen rules` prints it.

**Privilege drop.** Running the command in the nested user namespace,
which owns nothing, with all capability sets cleared and `no_new_privs` set,
and checking the result before `exec` (section 5, step 9).

**Report.** The summary of a run: what was approved, when the command
started and ended, how it ended, and the drop counters. Printed to stderr as text at the end of every run;
written as JSON to `--report FILE` (section 4.5).

## 3. Requirements

- Linux with user namespaces: `user.max_user_namespaces` greater than 0,
  and, where that setting exists, `kernel.unprivileged_userns_clone = 1`.
  With `kernel.apparmor_restrict_unprivileged_userns = 1`, the installed
  Playpen binary needs the AppArmor profile `packaging/apparmor/playpen`,
  which lets Playpen's own processes create user namespaces and stacks a
  profile that refuses it on the programs Playpen starts, the command
  among them; `pasta` starts unconfined (see the AppArmor section of
  DESIGN.md).
- Kernel support for network, PID, mount and IPC namespaces, nftables
  with the `inet` family, dynamic sets with counters, `reject`, and, for a
  run with an end time, the `meta time` match (Linux 5.4 and nftables
  0.9.3 or later).
- Landlock ABI 9 or later (`LANDLOCK_ACCESS_FS_RESOLVE_UNIX`), with
  `landlock` in the kernel's active security modules. Without it `run`
  does not start unless `--without-landlock` is given.
- `nft` (nftables). Found from the `PLAYPEN_NFT` environment variable, else
  `PATH`, else `/usr/sbin`, `/usr/bin`, `/sbin`, `/bin`. It is the
  operator's own tool, and its output is trusted to be nft's. Playpen
  bounds a real `nft` that hangs or sleeps (in uninterruptible sleep too),
  that exits with an error or prints garbage, or whose listing never
  answers: each costs a bounded wait, is said, and fails the run or its
  drop count. It does not defend against an `nft` that forks children
  which escape or outlive it, or that otherwise acts against playpen: such
  a tool can already print false counters (plan section 14.35).
- `pasta` (passt package), unless `--no-network`. Found the same way, with
  `PLAYPEN_PASTA`.
- Not running as root (playpen refuses).
- For VM sockets kept inside the sandbox: Linux 7.0 or later, with the
  `vsock` module loaded, or loadable by its autoload. A kernel with VM
  sockets that cannot confine them runs the command and says so (section
  8); a kernel without VM sockets needs nothing.

No setuid helper, no subuid/subgid ranges, no host setting changes, with
one exception: where `vsock` is not loaded, playpen loads it by creating
one AF_VSOCK socket, as any process can (section 5, step 3). A network
namespace that exists when the module is loaded stays `global`, and the
command could otherwise load it itself, from inside the sandbox.

## 4. Commands

Every public command accepts `--help` and `--format text|pretty|json`.
The global format may appear on either side of the command name and overrides
`FORMAT`. With neither set, a terminal selects pretty output and a pipe selects
text. Workload argv starts after `--`. `playpen help [COMMAND] --format json`
describes the public command tree, argument requirements, examples and workflow.
`playpen version --format json` returns the binary version, `capabilities`
(`["pass-broker-v1"]`) and `hallpass_revision` (the full hallpass commit that
the published hallpass crate this build links was built from). JSON objects include
an `advice` array. In JSON mode a usage error produces an error object on stderr
and exits 2.

### 4.1 `playpen run`

```text
playpen run --pass FILE [--only LABEL]... [--pass-hosts]
            [--pass-dir-writable | --pass-broker]
            [--host NAME=ADDR]... [--until RFC3339] [SOCKETS]
            [--format text|pretty|json] [--report FILE] [--capture FILE]
            [--live-drops] [--on-drop cut|stop] -- COMMAND [ARGS...]
playpen run [--allow SPEC]... [--host NAME=ADDR]... [--until RFC3339]
            [--no-network] [SOCKETS] [--format text|pretty|json]
            [--report FILE] [--capture FILE] [--live-drops]
            [--on-drop cut|stop] -- COMMAND [ARGS...]

SOCKETS = [--expose PATH]... [--display] [--hide PATH]...
          [--without-landlock] [--new-session | --private-tty]
```

Runs `COMMAND` (looked up on `PATH`) in the sandbox with the caller's
environment, working directory and standard streams (see the JSON output option below). Every other file
descriptor the caller passed is closed at `exec`. The environment is not
changed: variables such as `DBUS_SESSION_BUS_ADDRESS` or `SSH_AUTH_SOCK`
still name sockets the command cannot reach.

Standard input, output or error that is a socket is checked first.
Allowed: Unix sockets. Refused (exit 2, `standard output is ...;
nothing was run`): every IP socket, that is UDP and raw sockets (they can
send to any address) and TCP sockets, listening, unconnected or connected
(a connected one can be disconnected and connected again to any address);
and sockets of any other family. With `--without-landlock` a Unix socket
is allowed only when it is a connected stream or sequenced-packet socket
or a listening one; any other could be connected to a Unix socket of the
host. The message says to give the command a pipe, a file or a terminal
instead (`| cat`, `< /dev/null`).

**`--pass FILE`**. Take the approval from a hallpass pass:

- The file is read with `hallpass::load`: not a symbolic link (also if one
  is swapped in while opening), a regular file, not writable by group or
  others, at most 1 MiB, UTF-8, and every validation rule of the pass
  format. Then its window is checked at the current time
  (`check_window(now, 0)`).
- Refused (exit 2, `refused:`, the hallpass code and message, `nothing was
  run`): a missing or unreadable file (`io`), `symlink`,
  `not-regular-file`, `too-large`, `insecure-permissions`, `invalid-pass`
  (see below), `not-yet-valid`, `expired`, `revoked`.
- An `invalid-pass` refusal has a heading line (the code, the number of
  problems, and the check ``playpen rules --pass FILE``), then one
  indented line per problem, `FIELD: what is wrong and what to write`. The
  hallpass wording, which points to `hallpass check`, is not used: playpen
  does not ship that command. In JSON (`rules`), the error object has the
  heading as `message` and `problems`, an array of the same lines without
  the indent.
- The allow list is exactly the pass's destinations in file order: one
  allow rule per destination and port range (`ports = [443, "8000-8100"]`
  gives two rules), with the destination's address or network and
  protocol.
- A destination playpen cannot enforce is refused, naming its label:
  loopback (hallpass accepts it when listed; inside the sandbox loopback is
  always allowed and the host's loopback cannot be reached). Use `--only`
  to leave such a destination out.
- The end time is the pass's `valid_until`.
- Cannot be combined with `--allow`: the pass lists every destination the
  owner approved in writing, and an `--allow` beside it would add one the
  owner did not. Cannot be combined with `--no-network` either. Both
  combinations are refused with a message that says why.
- The pass's `[ceilings]` are not used and not shown. playpen limits where
  packets go, not how many, so it does not spend from the ledger and never
  writes beside the pass. A tool that counts calls or requests must spend
  itself (hallpass's `spend`), outside the sandbox: inside, the pass and
  its ledger are `/dev/null` (see "The pass inside the sandbox" below).
- Times are judged against the real clock. hallpass's
  `HALLPASS_UNSAFE_TEST_CLOCK` belongs to the hallpass command and has no
  effect on playpen.

**`--only LABEL`** (repeatable, needs `--pass`). Use only the destinations
with these labels (in file order, whatever the order of the options). A
label the pass does not have is refused, listing the labels it has. Network
and broadcast exclusions come from the complete pass. An unselected
destination can exclude an address from a selected network rule. A
single-address rule grants its own ports and protocol only when selected.
`--only` without `--pass` is refused.

**While the command runs, with `--pass`**, the supervisor re-reads the
pass every 2 seconds (`pass::RECHECK_INTERVAL`) with the same loader, and
once more just before the command starts. It stops the command, the same
way as at the end time (egress closed in the firewall, then SIGTERM, a
grace of 3 seconds, then SIGKILL to the whole PID namespace; see
`--until`), and prints why, when the pass:

- cannot be read or no longer validates (deleted, moved, made a symbolic
  link, made writable by others, a syntax error, a half-written file);
- is in a directory that was moved or replaced (see "The pass's
  directory" below);
- is revoked, expired, or not yet valid (for example `valid_from` moved
  later, or `valid_until` moved earlier and passed: the stop then comes
  within one interval of the new end, not at it);
- has a different `id` or `approval.owner` than at start;
- no longer has a destination in use (by label), or a destination in use
  now converts to different allow rules (address, network, protocol or
  ports changed, narrowed or widened);
- adds a network or broadcast exclusion inside a network rule already in
  use, including through an unselected destination.

Any other edit (a raised or lowered ceiling, a later `valid_until`, a new
destination, a changed `hostname`, `name`, `reference`, comment, or a
destination not in use) prints once per new digest that the run continues
under the rules loaded at start. Nothing an edit adds applies to the
running command: the only change made to the ruleset in the kernel after
start is the cut that closes egress, and the end time is never moved
later. With `--pass-hosts`, a changed,
added or removed `hostname` of a single-address destination in use is such
an edit too: it changes no rule, so the run continues, and `/etc/hosts`
keeps the names written at start. The notice then says ``the hostname of
destination `LABEL` changed``. If the pass is rejected by the
re-read just before the command starts, the run stops with `nothing was
run` (exit 1, like an end time that passes during set-up).

**The pass inside the sandbox.** The pass, and the hallpass ledger
`PASS.ledger` when it is a regular file at start, are `/dev/null` inside
the sandbox, as with `--hide`. The command reads nothing there. It cannot
rename, remove or replace either file (`EBUSY`) or hard-link it (`EXDEV`),
and what it writes goes to `/dev/null`. A tool inside the sandbox that
reads the pass (for example `hallpass permits`) reads nothing either.

This lasts until the file is replaced on the host. An edit that writes a
new file and renames it over the pass (most editors, `sed -i`) leaves the
new file visible inside. A command that could write the pass's directory
could then read the new pass and rename another file over it before the
next re-read, so playpen keeps the command from changing that directory:

- **Hidden already**: the pass's directory is, or is inside, a `--hide`
  directory, or a directory the mount layer replaces (section 7) with no
  `--expose` path at or above the pass's directory and at or below the
  replaced one; and that directory is not the working directory and does
  not hold it (a process keeps reaching the real directory it started in
  through relative paths). playpen adds nothing.
- **Hidden by playpen**: the directory holds nothing but the pass and
  playpen's own files (the `.ledger`, and the `--report` and `--capture`
  files when they are there; all four are `/dev/null` inside anyway). It
  gets an empty read-only tmpfs over it, as with `--hide`. Inside, it is
  empty and nothing can be created in it.
- **Read-only**: the directory holds other files too. It is bound onto
  itself read-only (recursively, so file systems mounted below it stay
  visible; still `nosuid`, `nodev` and `noexec` where the host's mount
  is). The command reads what is in it, but cannot create, rename, link or
  remove an entry there, or write a file in it (`EROFS`), whatever path it
  takes (a symbolic link, a relative path, `..` from a directory below,
  `/proc/self/cwd`); the directory itself cannot be renamed (`EBUSY`). A
  Unix socket in it can still be connected to. After an owner's edit the
  command can read the new pass, but cannot replace it.
- **Refused** (exit 2, `refused: --pass FILE: the pass's directory, DIR,
  ...`, `nothing was run`): the directory is the working directory
  (`is the working directory`), holds it (`holds the working directory
  CWD`), or is at or below an `--expose` path (`is inside --expose PATH`).
  playpen cannot make the directory the command works in read-only or hide
  it, and does not narrow what `--expose` gives. The message says why,
  what the command could do, and how to fix it: move the pass to a
  directory of its own outside the working directory (or outside the
  exposed path), hide its directory with `--hide DIR` (for an exposed
  path), or give `--pass-dir-writable`. `plan` refuses the same way.

The directory is the pass's directory with symbolic links resolved, and is
checked at start. Each case but the first adds the clause `pass directory:
DIR (hidden from the command)`, `(read-only for the command)` or
`(writable by the command, --pass-dir-writable)` to the start line, and
the report has `pass.directory` (section 4.5).

In every case, each directory from the one below `/` down to the pass's
directory (symbolic links resolved) is bound onto itself inside, writable
as before. The command cannot rename or remove any of them (`EBUSY`), or
rename another directory onto one, and `umount` of one fails (`EPERM`).
What is in them stays as writable as on the host. With `--pass-broker` the
same holds for the directories down to the hallpass state directory. When
one of these binds is above the working directory, playpen enters the
working directory again through the binds. When that leads to another
directory (the working directory is under a `--hide` path), the command
does not start, and playpen says `the working directory DIR is hidden
inside the sandbox`.

A re-read also checks that the pass's path still leads to the directory
playpen opened. When the directory was moved on the host, the run stops
(`stopped_by_pass`), and the message ends with `the directory playpen
holds is now at DIR` (or `was removed`), so the operator can put it back.

**`--pass-dir-writable`** (needs `--pass`). Leave the pass's directory as
it is: no refusal, no read-only bind, no tmpfs. A NOTE follows the start
line: `the pass's directory, DIR, is writable by the command
(--pass-dir-writable). Inside, the pass is /dev/null until it is replaced:
an edit that writes a new file (sed -i and most editors do) makes the new
pass visible there, and the command can read it and put another in its
place before the next re-read. Keep the pass in a directory of its own,
outside the working directory, and leave out --pass-dir-writable: playpen
then makes that directory read-only for the command, or hides it`. A pass
whose directory is hidden already gets neither the NOTE nor the clause.
The plan has `pass_dir_writable: true` only when the option is given.

**`--pass-broker`** (needs `--pass`; not with `--pass-dir-writable`).
Serve the pass to the command over one Unix socket, with the path in
`PLAYPEN_PASS_BROKER`, and record the command's spends in the pass's ledger
and the hallpass witness. The hallpass state directory is hidden from the
command. "The pass broker" (after section 4.2) has the protocol.

**The pass's directory.** playpen opens the pass's directory at start
(`O_PATH`) and reads the pass through it, by name, at start and on every
re-read. A pass replaced in that directory, as the owner's edit does, is
read as before. After each re-read playpen checks that the path to the
directory, as given, still leads to the directory opened at start (same
device and inode). If not, the re-read withdraws the pass: `the directory
of the pass, DIR, was moved or replaced: the path now leads to another
directory, so the owner's edits would no longer reach the file playpen
reads`, or `the directory of the pass, DIR, was moved or removed (ERRNO)`.
A directory moved away and back between two re-reads is not seen.

**`--allow SPEC`** (repeatable). Grammar:

```text
SPEC   = ADDR4 ":" PORTS "/" PROTO
       | ADDR4 "/" PREFIX ":" PORTS "/" PROTO
       | "[" ADDR6 "]" ":" PORTS "/" PROTO
       | "[" ADDR6 "/" PREFIX "]" ":" PORTS "/" PROTO
PORTS  = PORT | PORT "-" PORT        (1..65535, first <= last)
PROTO  = "tcp" | "udp"               (lower case)
ADDR4  = four plain decimal parts 0..255, no leading zeros
ADDR6  = an IPv6 address without zone (%...)
PREFIX = plain decimal, 0..32 for IPv4, 0..128 for IPv6
```

Numbers are plain decimal: no sign, no leading zeros. Refused, with a
message saying why:

- host names (anything with a letter in the IPv4 position);
- IPv4 with leading zeros, fewer than four parts, or integer forms;
- IPv6 without brackets, with a zone, or IPv4-mapped (`::ffff:a.b.c.d`);
- a prefix with host bits set (`192.0.2.1/24`), or longer than the address;
- port 0, reversed ranges, ports above 65535;
- networks that include unspecified (`0.0.0.0/8`, `::`), loopback
  (`127.0.0.0/8`, `::1`), multicast (`224.0.0.0/4`, `ff00::/8`), the IPv4
  broadcast address, or IPv6 link-local (`fe80::/10`) addresses;
- anything with whitespace, control characters or non-ASCII.

There is no keyword for "every address". A prefix written outside the
brackets (`[::]/0:443/tcp`) is refused with `the prefix is outside the
brackets; put it inside the brackets: [::/0]:443/tcp` (the address and
prefix are the ones given; the corrected spec can itself be refused, as
this one is). A network that includes an unapprovable range and has a
prefix shorter than /8 is refused with a pointer to the README's lines for
"every public address on one port". Those lines are 51 IPv4 networks
that together are `1.0.0.0` to `223.255.255.255` without `127.0.0.0/8`,
the private networks (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`),
shared address space (`100.64.0.0/10`) and link-local addresses
(`169.254.0.0/16`, with the metadata address), and `2000::/3` for IPv6. A
unit test reads them from the README and checks that they cover exactly
that set and do not overlap.

IPv4 link-local addresses (`169.254.0.0/16`) are accepted, because the
operator typed them; a pass refuses them. A pass is an owner's written
approval and is held to the hallpass rules, while `--allow` is the
operator's own choice. When an allowed grant covers a cloud instance
metadata address (169.254.169.254 or fd00:ec2::254) on some TCP port, the
start line is followed by `playpen: NOTE: the allow list includes ADDR, the
cloud instance metadata address; a command that reaches it may read this
machine's cloud credentials`. A grant covers the address when its network
contains it, so `169.254.0.0/16:80/tcp` does.

**`--no-network`**. No pasta: the sandbox has `lo` and `discard0`, a
`dummy` interface that discards what is sent to it. Both default routes
lead to `discard0`, so a packet to another host reaches the output chain
and is dropped and counted like any other (section 6). Nothing passes the
filter to `discard0`, and what did would go nowhere. Cannot be combined
with `--allow`.

With none of `--pass`, `--allow` and `--no-network`, playpen refuses: an
empty allow list is almost always a mistake.

**`--host NAME=ADDR`** (repeatable). Inside the sandbox, `NAME` resolves to
`ADDR` through the generated `/etc/hosts` and through the DNS stub ("Name
lookups" below). `NAME` is a host name (labels of
letters, digits and `-`, not starting or ending with `-`, at most 63
characters per label and 253 in all, not all digits); it is lower-cased.
`ADDR` is a literal address, as strict as in `--allow`, with or without
brackets for IPv6. Brackets around an IPv4 address are refused: the message
says to write `NAME=192.0.2.1`. `ADDR` must be covered by some `--allow` rule (any port
or protocol), otherwise playpen refuses; the network and broadcast
addresses of a listed network (section 6.1) are not covered. With `--pass`, `ADDR` must be in
the address or network of a destination in use (after `--only`), for at
least one port; otherwise playpen refuses, naming the labels in use.

A destination's `hostname` in the pass is informational: it grants nothing,
and playpen uses it to fill `/etc/hosts` only with `--pass-hosts`. Without
`--pass-hosts`, when a destination in use has a `hostname` that no `--host`
maps, the start line (and a `--host` refusal) ends with `host names in the
pass grant nothing and are not resolved; if the tool needs them, map them
with --host NAME=ADDR (destination LABEL)`; for a network destination
`ADDR` is written `ADDR-IN-NETWORK`. When one of them is a single address,
the start line adds `; --pass-hosts maps the name of each single-address
destination to its address`.

**`--pass-hosts`** (needs `--pass`; without it, a usage error, exit 2).
For each destination in use (after `--only`) that has a `hostname` and is
a single address, `/etc/hosts` gets the line `ADDR NAME`, after the
`--host` lines. `NAME` is the `hostname` in lower case. playpen looks
nothing up and adds no rule: the name and the address both come from the
destination the owner wrote, so the address is one the pass approves.

- Two destinations with the same `hostname` give that name both addresses.
  Two destinations with the same `hostname` and the same address give one
  line.
- A destination without a `hostname` is skipped. So is a network
  destination with one; the start line is then followed by ``playpen:
  NOTE: --pass-hosts does not map NAME: destination `LABEL` is a network
  (NETWORK), not one address. If the tool needs the name, map it with
  --host NAME=ADDR-IN-NETWORK``. A `hostname` that `--host` would refuse
  (hallpass also accepts `_`) is skipped with a NOTE that says so.
- A `--host` for the same name (compared in lower case) wins: the pass's
  entries for that name are left out, and the names clause of the start
  line says `--host NAME replaces NAME=ADDR (pass: LABEL)`. No NOTE is
  printed for a network destination whose name a `--host` maps.
- The start line, the plan's `hosts` and the report's `hosts` list each
  entry taken from the pass as `NAME=ADDR (pass: LABEL[, LABEL]...)`, after
  the `--host` entries. Without `--pass-hosts` the start line ends with the
  hint above instead.
- The allow list, the ruleset and `playpen rules` are the same with and
  without `--pass-hosts`.
- A mid-run edit of a `hostname` does not stop the run (see the re-read
  rules above).

A pass with `[ceilings]` has terms that playpen does not enforce: it
limits where packets go, not how many. The start line is followed by one
`playpen: NOTE: the pass's ceilings (KEY, KEY) are not enforced by playpen
...; an application-level enforcer must apply them`, with every ceiling
key in the pass (the ceilings apply to the whole pass, not to `--only`).
A pass without ceilings prints no such NOTE. `playpen rules --pass` prints
the same NOTEs (and the one for `names`) on stderr, without `playpen: NOTE:`
in the JSON `notes` array. `plan` already has the keys in
`pass.coverage.external_ceilings`; it gets no new field.

A destination's `names` in the pass (the only host names the owner approved
on that address) is **not enforced**: playpen filters addresses and ports
and cannot see the name inside a request, least of all an encrypted one.
The rules for such a destination are the same as without `names`. When a
destination in use lists names, a second start line says so: `playpen:
NOTE: the pass approves these destinations only for the listed host names:
LABEL (NAME, NAME). … it does NOT enforce this; the command must send only
those names`. Keeping to the names is the job of the tool that writes the
request (`hallpass permits --name`), run outside the sandbox, where the
pass can be read. A change to `names` alone changes no
rule, so the running command is not stopped.

**`--until RFC3339`**. The approval ends at this moment. It must be an RFC
3339 timestamp with an explicit offset (`Z` or `+hh:mm`); `-00:00`
("unknown offset") is refused. A time at or before now is refused. With
`--pass`, it may only make the end earlier: a time later than the pass's
`valid_until` is refused (`--until can only end the run earlier`); equal
or earlier replaces `valid_until` as the end time.

The end time is enforced twice. The ruleset refuses every packet that is
not loopback from the end second on (the end time rounded down to a whole
second; section 6.1). This rule is in the kernel and does not depend on
playpen running: it holds while playpen is stopped or stuck. It reads the
system's wall clock (nftables `meta time`), so setting the clock forward
closes egress early and setting it back delays the rule.

The supervisor stops the command when a monotonic deadline fixed at the
start of the sandbox has passed, or the system clock shows the end time,
whichever is first: setting the clock back does not extend the run, and
time the machine spent suspended counts. It then asks the sandbox to close
egress in the firewall (the cut: section 6.1) and waits up to 2 seconds
(`sandbox::CUT_LIMIT`) for the answer. When the cut is confirmed, it
prints why, sends SIGTERM to the command, and after a grace of 3 seconds
kills the whole PID namespace with SIGKILL. During the grace the command
can still use loopback but nothing else, so it cannot finish politely over
the network. When the cut fails or is not confirmed in time, playpen says
so and kills the whole PID namespace with SIGKILL at once, without the
grace.

**Host Unix sockets.** By default the command cannot connect to, or send
by address to, any pathname Unix socket created outside the sandbox
(Landlock; the connection fails with "Permission denied"), and the places
where host sockets usually are look empty (section 7). Sockets the command
creates itself work, anywhere it may create them. Abstract sockets of the
host do not exist inside (the network namespace has its own).

**`--expose PATH`** (repeatable). Let the command reach this host socket,
or every socket below this directory. `PATH` must exist and is resolved to
its canonical form (symbolic links followed); `/` is refused. If the mount
layer hid it (for example a socket in the runtime directory), it is bound
back into place at the same path. An `--expose` path inside a `--hide`
path is refused.

**`--display`**. Expose the display: the Wayland socket named by
`WAYLAND_DISPLAY` (an absolute path, or a name in `XDG_RUNTIME_DIR`), the
X11 socket `/tmp/.X11-unix/XN` for a local `DISPLAY` (`:N`, `:N.S`,
`unix:N`; a display over the network is never exposed), and the file named
by `XAUTHORITY` if it exists. Those that exist are exposed; if none does,
playpen refuses (exit 2) and says what it looked for. Off by default,
because an X11 server lets any client type into other windows.

**`--without-landlock`**. For kernels without Landlock ABI 9: run without
the Landlock rule. The mount layer still applies, and in addition every
socket found under `/run`, `/tmp` and `/var/tmp` at start (not following
symbolic links; more than 2,000,000 entries stops the run with `nothing
was run`) gets `/dev/null` bound over it, except exposed ones. Sockets
anywhere else (for example in the home directory), and ones created after
the start, stay reachable. Without this option and without Landlock ABI 9,
`run` stops with a message that says so (exit 1, `nothing was run`).

**`--new-session`**. Run the command in a new session with no controlling
terminal, so it cannot push input into the caller's terminal with
`TIOCSTI`. This is the default when the kernel allows `TIOCSTI` for
unprivileged processes (`/proc/sys/dev/tty/legacy_tiocsti` is missing or
not `0`). In this mode playpen passes Ctrl-C (SIGINT), Ctrl-\ (SIGQUIT) and
resizes (SIGWINCH) from the terminal on to the command's process group,
Ctrl-Z works as below, reading the terminal on stdin works, but `/dev/tty`
cannot be opened (password prompts that use it fail) and a shell inside has
no job control.

**`--hide PATH`** (repeatable). Hide one more host path from the command:
a directory gets an empty read-only tmpfs over it; anything else gets
`/dev/null` bound over it. A path that does not exist is ignored, and playpen
prints a note to stderr naming the explicit `--hide` path that was not found.
A dangling symlink is treated the same way. Command stdout is unchanged.
Applied after the mount layer and `--expose`.

**`--private-tty`**. Run the workload with a private controlling terminal.
Start playpen in the foreground and dedicate its controlling terminal’s
keyboard input to this run. A pipe or file on stdin stays connected to the
workload. Programs can open `/dev/tty` for keyboard input, and shells can
use job control. Playpen forwards signals addressed to its PID or process
group to the private foreground job. Redirected output retains its destination. Terminal
availability is checked at launch. The plan digest covers `--private-tty`.
Under `--profile native`, a run started at a prompt (standard input and
output on the terminal, playpen in its foreground) gets a private terminal
without the flag, and the command finds it by name: `/dev/tty` and its
`/dev/pts` node are in the private root. A native run with either stream
redirected keeps the caller's terminal, with no terminal device inside;
`--new-session` gives none. The digest covers only the flag. There is no
`/dev/ptmx` inside: the command cannot make terminals of its own.

**The private root's `/etc` under `--profile native`.** It holds only
what playpen writes for the run: `passwd` and `group` naming the
command's user, and `hosts`, `resolv.conf` and `nsswitch.conf` as section
7 gives them. Where the host has a directory `/etc/alternatives`, it also
holds one, with a symbolic link of the same name and target for each
symbolic link in the host's, and nothing else of that directory (Debian's
`README` there is left out). Debian and Ubuntu reach `awk`, `cc`, `c++`
and other programs through these links (`/usr/bin/awk` to
`/etc/alternatives/awk` to `/usr/bin/mawk`, say); a target is resolved in
the private root, so one outside what the root shows leads to nothing.
The link names and targets are visible to the command. Nothing else of
the host's `/etc` is in the root unless `--ro` grants it (`--ro /etc/ssl`,
say).

**Files under `--profile native`.** Landlock restricts the command's file
access inside the private root, under the mounts and modes: read and
execute in `/usr` (and `/bin`, `/lib`, `/lib64`, `/sbin`) and each `--ro`
grant; read in `/etc` and `/proc`; read, write and device control on the
`/dev` nodes; every right but making device nodes in `/dev/shm`, the home, `/tmp`,
`/var/tmp` and the `--workspace-copy` or `--workspace-overlay` directory. Nothing else, so the
command cannot list `/` (`Permission denied`), and a path a later change
exposed by mistake stays closed. With `--fixture` the helper, which is
playpen itself, may also be read and run. The profile needs every file
right of Landlock ABI 9; on a kernel that lacks one it is refused, and
the message names the rights missing.

**Workspaces under `--profile native`.** `--workspace-copy DIR` copies DIR,
as you, into a directory of the run's own under the cache
(`$XDG_CACHE_HOME/playpen/runs`, or `~/.cache/playpen/runs`), gives the
copy to the command's ID and makes it the lower layer of an overlay
(`userxattr`, `nosuid`, `nodev`) at DIR's host path, as the command's
working directory. Files are cloned where the filesystem can (a reflink)
and copied otherwise. The copy is not written again: the command's changes
go to the overlay's upper layer, bounded as below. The copy is the
command's, so no ID mapping is needed and any supported kernel will do.
`--workspace-overlay DIR` (not with `--workspace-copy`) makes the same
copy with every file that has data a reflink of DIR's file, sharing its
blocks: the import costs a walk of the tree's metadata, not its bytes. If
a file cannot be one (`EOPNOTSUPP`, `EXDEV`, `EINVAL` or `ENOTTY`: DIR is
not on btrfs or xfs, or the cache directory is on another filesystem), the
run is refused before anything runs, naming `--workspace-copy`; a tree with
no file that has data is imported anywhere. That import, which nothing
outside the run has a path into, is the lower layer of an overlay
(`userxattr`, `nosuid`, `nodev`) mounted at DIR's host path as the
command's working directory; the import stays yours and is never written.
The run's directory, which holds the copy or the import, is set to mode
`0700` and checked (whatever the umask; the run is refused otherwise), also
while a killed run's directory waits for removal. In both modes every
change goes to the overlay's upper directory, which is not on disk: it is on a tmpfs that the
run makes in its own namespaces and never attaches, so no path of the host
or of the run reaches it and no other host user, a subordinate ID of
another run included, can reach what the command leaves there, such as a
set-user-ID file, which is yours. It goes with the run. The tmpfs is
bounded by `--write-max SIZE` (default: the `--memory-max` ceiling, so
8G by default, and 8G with `--without-limits`) and by one inode per 4 KiB
of it, at least 1024: an unprivileged launcher can bound no host
directory, since quotas, qgroups and loop images all need root. Past either
bound, writes in the workspace fail with `ENOSPC`, and the run goes on to
its end and report. The changes are held in memory and count against
`--memory-max`, so with `--write-max` at or above the ceiling the
memory ceiling can end the run first. The first write to a file of the
tree copies the whole file into the upper layer. The start line and the
report give both bounds. An unprivileged overlay cannot record a renamed
directory, so `rename(2)` of a directory that came from the tree fails with
`EXDEV` (invalid cross-device link); `mv` and most tools then copy and
delete instead, and the start line says so. Renaming a file, or a directory
the command made, works. With the subordinate ID the overlay is ID-mapped before
it is attached, so that the command owns every file of the tree in its
view (it reads `0600` files and enters `0700` directories) and what it
creates is yours on disk. Linux before 7.3 cannot ID-map an overlay
(`EINVAL`): playpen asks the kernel with a check of its own before the
import, and refuses then (and when the check cannot be made), naming
`--workspace-copy` and `--identity caller`; with `--identity caller` no
mapping is needed. In both modes the host's DIR is only read; links are
copied as links, hard links within the tree stay linked, sockets, FIFOs,
devices and other filesystems below DIR are left out and listed, and
set-user-ID and set-group-ID bits are dropped. The tree is read file by file
while it may be changing, so the input is captured bytes, not a version of
DIR. When the run ends, what the run made is removed: a run whose removal
fails exits non-zero. What a killed run left is removed by the next native
run as it starts, or by `playpen cleanup`. A native run spends at most
5 s on that removal: then it kills the removal with its process group
and goes on, saying `stopped removing what killed runs left after 5 s`;
a process of that group that `SIGKILL` does not end within 2 s (a mapping
tool in uninterruptible sleep) is left running and named with its PID
and state (`it was left running: in its process group, PID N had not
ended 2000 ms after SIGKILL: ...`).

**Memory and tasks under `--profile native`.** The command's processes run
in a cgroup that the user's systemd manager delegates to playpen: playpen
asks it for a transient scope with `busctl --user` and puts every process
of the sandbox in a group there with at most `--memory-max` of memory
(default 8G; K, M, G and T are powers of 1024), no swap, and at most
`--tasks-max` processes and threads (default 4096). Past the memory
ceiling the kernel kills a process of the command, normally the largest,
and playpen says the command ran out of memory (or, when the run never reached its own ceiling, that the shortage was outside the run, on the host or in a group above it such as your session); past the task ceiling new
processes and threads are refused. playpen itself, its witness and the
pass broker run in a sibling group, outside the ceilings. The report's
`resources` gives the ceilings, the delegated controllers, the peaks, the
processes killed for memory and the tasks refused. An overlay workspace's
changes are held in memory and count against the memory ceiling. The ceilings bound the
command, not you: your own session could raise them. Without a user
manager to ask (no `DBUS_SESSION_BUS_ADDRESS` or `XDG_RUNTIME_DIR/bus`),
without the `memory` and `pids` controllers delegated, or with no
`memory.swap.max` to close swap (swap accounting off, whether or not swap
is on now), the profile is refused; each ceiling is read back before the command starts; `--without-limits` runs it without ceilings, and the start line
and the report say so. The scope ends with playpen, and the user manager
removes it.

**IDs under `--profile native`.** Each run gets a user ID and a group ID of
its own from the top 64 of your subordinate ranges (fewer when the ranges
are smaller), so two runs at once cannot signal each other or read each
other's private files. playpen holds the ID with a lock in
`/run/user/UID/playpen/slots` (named by your user ID, not by
`XDG_RUNTIME_DIR`, so every run of yours locks in one place; playpen
checks that it sees the same mount there as your systemd user manager, and
refuses the profile from another mount namespace, as inside another
sandbox, where its lock would not be the one runs outside take) from before
it is used until the run's
processes are gone and its workspace copy is removed; then the ID is free
again. An ID whose run was killed stays out of use until nothing of it is
left, which `playpen cleanup` (for the runs of its own `XDG_CACHE_HOME`) and each native run, as it starts, check.
An ID that some other process already runs as, or holds as a
supplementary group, such as one of a rootless container, is not given. With every ID taken the run is refused and says
how many are held, kept out of use, or in use elsewhere. Without a
`/run/user/UID` that is yours alone (mode `0700`), with `/proc` mounted
`hidepid` (which hides the processes playpen must see to know an ID is
free), or when a process's IDs in `/proc` cannot be read, the profile is
refused;
`--identity caller` runs as you instead. The report's `workload_ids` gives
the IDs, and how many processes run as other IDs of your ranges, as a
rootless container engine's do: a range reserved for playpen keeps them
apart.

**System calls under `--profile native`.** The command and everything it
starts run under a seccomp filter, installed on every thread just before
the command starts. It refuses, with `EPERM`: mounting and the new mount
API, `chroot` and `pivot_root`, `unshare` and `setns`, `clone` with any
namespace flag, BPF and `perf_event_open`, kernel modules and `kexec`,
kernel keys, `ptrace` and the cross-process memory calls, `pidfd_getfd`,
`userfaultfd`, `io_uring`, swap, `reboot`, `acct`, `quotactl`,
`open_by_handle_at`, `syslog`, and the `TIOCSTI` and `TIOCLINUX` terminal
requests. `clone3` gives `ENOSYS`, so the C library falls back to
`clone`; threads and processes start as usual. `socket()` opens
`AF_UNIX`, `AF_INET`, `AF_INET6` and route netlink; every other family,
and other netlink protocols, give `EAFNOSUPPORT`; `socketpair()` takes
`AF_UNIX` only. Calls of another architecture's ABI end the process; x32
calls give `ENOSYS`. The filter exists for x86_64 only: on any other
architecture `--profile native` is refused.

**Terminal and job control.** In the default attached mode, the command stays in
the terminal's foreground process group: Ctrl-C, Ctrl-\, resizes and
reading from the terminal reach it as they would without playpen, and a
shell inside (`-- bash -i`) has job control for its own jobs. Ctrl-Z (or
SIGTSTP sent to playpen) stops every process in the sandbox, including
those in other process groups or sessions, and then playpen itself, so the
shell shows the job as stopped; `fg` or `bg` continues playpen, which
continues exactly the processes it stopped. playpen does not stop for
terminal input or output.

SIGSTOP sent to playpen directly cannot be caught, so playpen cannot ask
for that freeze first. Instead playpen tells the sandbox's init every
second that it is running. When init hears nothing for 5 seconds
(`sandbox::SILENCE_LIMIT`: playpen is stopped, or stuck), it stops every
process in the sandbox itself and prints `playpen itself has been stopped
or stuck for 5 s ...; the command is paused until playpen continues`. When
playpen is heard again, init continues the processes it stopped, and
playpen checks the end time first, then re-reads the pass if due. When the end time has passed, the end time wins: the run is `stopped_by_until`, never `stopped_by_pass`, even if the pass has expired too. Five seconds
is the silence threshold. The time until processes stop also depends on
Linux scheduling the sandbox init and delivering its stop signals. The
ruleset's time rule does not wait for either: from the end second on, a
command that still runs while playpen is stopped reaches nothing but
loopback. A pass revoked while playpen is stopped is not seen until
playpen runs again.

When the shell that started playpen dies while the run is stopped, and
sends its jobs no SIGHUP (it was killed, for example), the run gets what a
stopped job gets without playpen, in every terminal mode: once the shell's
death leaves playpen's process group orphaned, the kernel sends the group
SIGHUP and SIGCONT. playpen continues the processes it stopped, the
command receives SIGHUP, and the run ends when the command does. A command
that ignores SIGHUP runs on. A shell inside, which has a process group of
its own, gets the SIGHUP from playpen. For this, in an attached run the
sandbox's init leaves the caller's session. So a process group that the
command itself makes is orphaned from the start: a read from the terminal
in that group's background fails with EIO instead of stopping (for
example under `timeout` without `--foreground`; section 8).

**`--report FILE`**. Write the JSON report to `FILE`, for every outcome,
refusals by policy included. The file is created (truncated) before
anything else, so it exists, empty, before the command starts; a symbolic
link at `FILE` is followed. If that fails, playpen refuses. When `FILE` is
a regular file:

- Inside the sandbox `FILE` is `/dev/null`, as with `--hide`. The command
  cannot read the report or change it, and cannot rename, remove or
  replace the file at that path (`EBUSY`) or hard-link it (`EXDEV`). Keep
  `FILE` outside the directories the command works in: a build that
  writes, renames or removes a file at that path gets `/dev/null` or
  `EBUSY` there.
- playpen writes the report last, after every process in the sandbox is
  gone, through the file it created. First it checks that the path still
  leads to that file (same device and inode), in the directory the path
  led into at start. The command can break this only by moving a
  directory above `FILE` and putting something new at the path.
- When the check fails, playpen writes the report through the file it
  created and also to a new file at the path: a temporary file in the
  directory the path now leads into, created with `O_EXCL|O_NOFOLLOW` and
  the first file's mode, then renamed over whatever is at the path. A
  symbolic link there is replaced, not followed. playpen prints
  `playpen: WARNING: the report file FILE was replaced while the command
  ran (WHY); playpen wrote its report there again, and exits with status
  N`, where WHY is `its directory was moved or replaced`, `the path now
  leads to another file` or `the path no longer leads to a file: ERRNO`.
  The report's `message` says the same, and playpen's exit status is 1
  where it would have been 0 (section 4.2).
- When the new file cannot be written, playpen removes what is at the
  path, so that no forged report is left there, prints the error
  `report-write-failed`, and exits 1 where it would have exited 0.
- The links in the path's directory are resolved at start, before the
  command runs, and the new file is written in that directory, opened
  without following a symbolic link: a directory the command swapped for a
  link makes the new file fail (`report-write-failed`), and nothing is
  written through the link. A directory that was a link at start works as
  usual.
- A playpen that is killed writes no report: the file stays empty (an empty
  file means playpen did not finish), or,
  after the move above, the path keeps what the command put there. Trust
  the report only when playpen's own exit status agrees with it.

A report to a pipe or a terminal (`/dev/stdout`) is not hidden and not
checked.

**`--capture FILE`**. pasta writes a pcap file (Ethernet link type) of every
frame on the sandbox's outside interface, in both directions, to `FILE`
(pasta's `--pcap`). That is the approved traffic and its replies, and
address resolution with pasta (ARP, IPv6 neighbour solicitation and
advertisement). A packet the output chain rejects (section 6.1) never
reaches that interface, so it is not in the file; the drop counters count
it. Traffic on the sandbox's loopback, and to the sandbox's own addresses,
does not cross the interface either.

- **The capture holds payloads**, including passwords, tokens and cookies
  the command sends in clear. Treat it like the pass: keep it, share it and
  delete it under the same rules.
- playpen creates `FILE` itself after the request checks pass, before
  anything is built: a new file (`O_CREAT|O_EXCL`), mode 0600, never
  through a symbolic link. Refused (exit 2, nothing runs, the report's
  `outcome` is `refused`): a name that exists (`already exists; playpen
  never overwrites a capture`), a symbolic link (`is a symbolic link`), a
  directory that cannot be written (`cannot create the capture file ...`),
  a directory that its group or others can write to unless it has the
  sticky bit (see DESIGN.md, "Packet capture"), and `--capture` with
  `--no-network` (there is no outside interface).
- pasta opens the file by name. When it cannot, it goes on without a
  capture; playpen checks that pasta wrote the pcap header into the file
  playpen created, and otherwise stops with `pasta did not write the
  packet capture to FILE ...; nothing was run` (exit 1).
- Inside the sandbox `FILE` is `/dev/null`, as with `--hide`: the command
  cannot read or change the capture.
- When nothing was run (`refused`, `not_started`), playpen removes the
  file again, if the name still leads to the file it created. When the
  command was released, the file stays, and the report's `capture` gives
  its path, size and SHA-256, read after pasta has exited. A run stopped by
  its end time or by the pass leaves a complete file: playpen waits up to
  2 seconds for pasta to exit by itself (it looks once a second whether
  the sandbox is gone) and sends it SIGTERM only after that.

**Drops while the command runs.** With `--events-fd`, `--live-drops` or
`--on-drop`, the sandbox's setup process reads the ruleset's `dropped` counter every 2
seconds while the command runs (`live_drops::INTERVAL`, the cadence of
the pass re-read), from 2 seconds after it starts the sandbox's init. When
the count differs from the one at its last listing, it lists the table and
reports each destination (address, protocol and port) it has not
reported before, with the packet count at that reading. So each
destination is reported once, within one interval of its first dropped
packet plus the time of the reading, while the command is still alive.
`--events-fd` gets one `denied` record for each ("Supervisor lifecycle
events" below); `--live-drops` prints a line; `--on-drop` learns of the
trip (below). Without these options the counter is read only at teardown,
as before.

- Each destination in the drop sets is reported: at most 1024 per
  address family (section 6.1), with `record` `"destination"`. When a
  family's drop set is full, each address and protocol in the
  per-address set of that family that no record has named is reported
  once, with `port` null and `record` `"address"`: at most 1024 more per
  family. A packet to an address beyond both is counted in `dropped`,
  but gets no record or line; the report then has
  `destinations_truncated` and `addresses_truncated`.
- After the approval ended, and once the cut is in place (section 6.1),
  every packet but loopback is refused by the time rule or the cut and
  counted in `refused_after_end`, not in `dropped`. It makes no `denied`
  record and no line.
- A destination first dropped in the last interval before the command
  ends can have no record or line. The report lists it.
- A reading that fails is tried again at the next interval. Nothing is
  sent on `--events-fd` for it.
- The report's `dropped` comes from the readback at teardown, with or
  without these readings, and is the complete record.

**`--live-drops`**. Print each new dropped destination on stderr while
the command runs, as the readings above find it:

```text
playpen: dropped: 198.51.100.7 tcp port 80 (not approved)
playpen: dropped: 198.51.100.66 tcp, port not recorded (not approved)
```

`port N` is there for TCP and UDP only. `, port not recorded` marks a
record from the per-address set (`record` `"address"`). The first 8 destinations get a
line each (`live_drops::SHOWN`). The 9th gets `playpen: dropped: more
than 8 destinations; see the summary at the end`, and later ones get
nothing; the summary at the end and the report list them. The first
failed reading prints `playpen: could not read the drop counter while
the command runs: WHY; playpen tries again every 2 s, and the summary at
the end reports the drops as usual`, once. Without `--live-drops`, stderr
gets none of these lines, whether it is the caller's terminal (attached
or with `--private-tty`), a pipe or a file. The plan digest covers
`--live-drops`.

Decision: the lines are printed only with `--live-drops`, also when
stderr is not a terminal; the `denied` records are sent whenever
`--events-fd` is given. stderr carries the command's own output, and
scripts and logs that read it get the lines they got before unless the
caller asks for more. DESIGN.md ("Drops while the command runs") has the
reasons.

**`--report-contacts`**. Record each address, protocol and port that the
command opened a flow to through a grant, in the private report's
`contacted` (see "Contacted destinations in private reports"). Needs
`--report FILE` or `--format json`, as `--report-grant-use` does, and
cannot be combined with `--shareable-report` (usage error, exit 2).
`playpen suggest` turns the record into options (see "Suggesting a
narrower allow list").

**`--on-drop cut|stop`**. Close all egress at the first packet the
firewall drops. The ruleset's refusal path adds the mark 0 to the `cut`
set before the `dropped` counter, and drops the packet instead of
rejecting it (section 6.1). So the first packet that gets there closes
all egress in the kernel itself, with no polling: from the next packet
on, the cut rule refuses everything but loopback, in both directions,
approved destinations and established connections included, until the
run ends. The packet that trips it gets no ICMP error. UDP still fails
with "Operation not permitted"; a TCP connect waits for its own timeout.

- `cut`: the command runs on and sees its connections fail.
- `stop`: playpen also stops the command once it learns of the trip, as
  at the end time. The readings above run with `--on-drop` alone too, and
  the first one that finds `dropped` above 0 tells the supervisor. The
  supervisor asks for the cut (it is in place already, so nothing
  changes, but the answer confirms it), prints the notice, sends SIGTERM,
  and SIGKILL 3 seconds later; or SIGKILL at once when the cut cannot be
  confirmed within 2 seconds. The command ends within one reading interval
  (2 s), the time of the reading, and the grace (3 s) of the packet:
  about 5 seconds.

The first reading that finds the trip while the command runs prints, once:

```text
playpen: a packet to an unapproved destination was dropped: 198.51.100.7 udp port 53 (--on-drop cut); the firewall now refuses all traffic but loopback, and the command keeps running
playpen: a packet to an unapproved destination was dropped: 198.51.100.7 udp port 53 (--on-drop stop); the firewall now refuses all traffic but loopback; sending SIGTERM to the command (SIGKILL in 3 s)
```

The first line is `cut`'s, the second `stop`'s. With several
destinations (packets sent at the same moment from other CPUs) it says
`packets to unapproved destinations were dropped: A, B`, at most 8 of
them, then `and N more`; with none (the reading could not list the
table) it says only `a packet to an unapproved destination was dropped`.
Nothing is printed when the command is being stopped already (end time,
pass) or has ended before the reading; the summary at the end has it.
The exit status is in section 4.2; the report fields `on_drop`,
`egress_cut` and `stopped_by_drop` in section 4.5. The plan digest covers
`--on-drop` and its value, and `playpen rules --on-drop` prints the
ruleset with it (`cut` and `stop` load the same ruleset).

Refused Unix sockets and name lookups do not trip it: the stub answers on
loopback, which is accepted. Nor do the IPv6 multicast listener reports
and router solicitations the output chain drops before the drop sets.
Other packets commonly trip it without any attack, which is why it is
off by default:

- multicast name lookups: mDNS (224.0.0.251 or ff02::fb, port 5353) and
  LLMNR (224.0.0.252 or ff02::1:3, port 5355);
- a client that sends to its own DNS server instead of the stub;
- a cloud SDK that probes the metadata address 169.254.169.254;
- a client that tries the other address family first, such as IPv6 for a
  service approved only over IPv4.

Decision: the trip statement adds the constant mark 0, not the packet's
mark (`meta mark`). Every packet in the sandbox has mark 0 and only the
setup process could change that, so the two add the same element; the
constant is the one element the cut rule and the supervisor's cut request
use, whatever the packet. Decision: with the option the refusal path ends
in `drop`. A reject sends its ICMP error to the command through the
output chain, after the cut is in place, so the cut would drop it and
count it, and the command would not get it either. Decision: the
supervisor learns of the trip from the `dropped` counter, not from the
`cut` set. Every packet counted there passed the trip statement first, so
a count above 0 means the cut tripped, and a cut the supervisor asked for
(end time, pass) never counts as a trip.

**`--format text|pretty|json`**. With JSON and no report path, stdout carries
one final JSON report. The workload’s stdout and stderr both stream to
Playpen’s stderr alongside supervisor diagnostics. With `--report FILE`,
the workload keeps its original stdout and stderr and the file receives the
report in every format. Keep stdout and stderr separate when parsing JSON.

playpen ignores a failed write to stderr (for example `EIO` after the terminal went away): it never panics, and the run, its teardown, its report and its exit status are the same as with a working stderr. After a failed write to stdout (a reader that closed the pipe early) it writes nothing more there.

The supervisor’s human-readable diagnostics on stderr include the following messages.

- just before the command starts, the start line. The first line is short:
  `allowing only SPECS until TIME; everything else is dropped`, with
  `with no time limit` when there is no `--until`; with `--no-network`:
  `no network, loopback only, until TIME; everything else is dropped`.
  Each further clause group is on its own line, prefixed `playpen:   `
  (playpen, colon, three spaces), so that a log filtered by the
  `playpen:` prefix keeps every line. The clauses keep their wording. In
  this order:
  - with `--pass`, `under pass ID ("NAME", owner "OWNER", sha256:DIGEST,
    window ends TIME, destinations LABEL, ...)`;
  - the names: `no DNS[, names NAME=ADDR, ...]; lookups recorded`. With
    `--pass-hosts` the names include the entries from the pass
    (`NAME=ADDR (pass: LABEL)`) and any `; --host NAME replaces ...`;
  - with `--pass` and no `--pass-hosts`, the `hostname` hint above;
  - with network and an end time, `from END-SECOND the firewall itself
    refuses all traffic but loopback`, where END-SECOND is the end time
    rounded down to the second (with `--pass`: `from END-SECOND, or once a
    re-read withdraws the pass, the firewall itself refuses all traffic but
    loopback`);
  - with `--capture`, `packet capture: PATH` (the absolute path);
  - with `--live-drops`, `dropped destinations printed while the command
    runs (the first 8)`;
  - with `--report-contacts`, `contacted destinations recorded`;
  - with `--on-drop cut`, `at the first dropped packet the firewall itself
    refuses all traffic but loopback, and the command runs on (--on-drop
    cut)`, or with `--on-drop stop` `... and playpen stops the command
    (--on-drop stop)`: what is recorded comes before what the first drop
    does;
  - `the command runs in its own session, without a controlling terminal`
    in detached mode, or `private controlling terminal` with
    `--private-tty` or a native run at a prompt;
  - `host Unix sockets: only the exposed ones` when `--expose` or `--display`
    gave a path, else `host Unix sockets: none reachable` (with
    `--without-landlock`:
    `host Unix sockets: hidden under /run, /tmp, /var/tmp and the runtime
    directory only (--without-landlock); sockets elsewhere stay
    reachable`);
  - `exposed: PATH, ...` when `--expose` was given;
  - a NOTE line for each `--expose` path that is a socket that runs programs
    on the host (the D-Bus session or system bus, systemd's private socket,
    `docker.sock`, `podman.sock`, `containerd.sock`), and for each exposed
    directory that is, or is above, the runtime directory or holds one of
    those sockets;
  - `hidden: PATH, ...` when `--hide` was given, the paths as typed. The
    file of `--capture` is hidden too, but it is not listed here: the
    `packet capture:` clause names it, and the operator did not ask to hide
    it. Nor are the pass, its ledger and the `--report` file, which playpen
    always hides (section 7): the list stays what the operator typed, as in
    the plan;
  - `display exposed: PATH, ...` with `--display`;
  - with `--pass`, unless its directory is hidden already, `pass
    directory: DIR (hidden from the command)`, `(read-only for the
    command)` or `(writable by the command, --pass-dir-writable)` (see
    "The pass inside the sandbox");
  - with `--pass-broker`, `pass broker: SOCKET (pass-broker-v1, in
    PLAYPEN_PASS_BROKER; hallpass REV12); the only path it exposes. The
    command reads the pass and spends from its ledger through it, with no
    write access to the pass, the ledger or the witness`, then `hallpass
    state directory: DIR (hidden from the command; the broker writes the
    witness there)` (`hidden from the command already` when `--hide` or
    the mount layer hides it);
  - always, last, the VM sockets as C found them in the sandbox's network
    namespace (section 5, step 4; the report's `vsock`): `VM sockets
    (AF_VSOCK): only the sandbox's own (VSOCK mode local)`; on a kernel
    that cannot create them, `VM sockets (AF_VSOCK): none, this kernel
    cannot create them`; on a kernel with VM sockets and no VSOCK
    namespace mode (before Linux 7.0), `VM sockets (AF_VSOCK): NOT
    confined, this kernel has no VSOCK namespace mode (Linux 7.0 has it):
    the command can reach the hypervisor, this machine's VMs and their
    VM-socket listeners; --hide /dev/vhost-vsock at least keeps it from
    acting as a VM`. A sandbox in mode `global` is not run, so it has no
    start line.

  The start line says nothing about ceilings. The NOTE lines follow it, one
  per line, each starting `playpen: NOTE:`: the ceilings the pass sets and
  playpen does not enforce, the `--pass-hosts` notes, when an allowed
  grant covers a cloud metadata address, the note described under
  `--allow`, and, with `--pass-dir-writable`, the note described under
  that option. The JSON report is unchanged;
- when packets to other hosts fail at routing in this sandbox (section 5,
  steps 6 and 8), once, after the start line: `NOTE: WHY. The drop counts
  of this run are incomplete: --fail-on-drop says unknown, and --on-drop
  and --live-drops do not see these packets`. WHY names the families and
  the cause, for example `IPv6 packets to other hosts fail at routing and
  are not counted (the host has no IPv6 default route, and playpen could
  not add one to pasta's interface: ...)`;
- when the end time is reached: `the approval ended at TIME; the firewall
  now refuses all traffic but loopback; sending SIGTERM to the command
  (SIGKILL in 3 s)`. When egress could not be closed: `the approval ended
  at TIME; egress could not be closed in the firewall (WHY), so the
  command is killed now with SIGKILL, without the grace`. WHY is the
  `nft` error, `nft add element did not finish in time and was killed with
  its process group` when it did not answer within 1.5 s, `the cut could
  not be confirmed: nft add element left less than 250 ms of the 1500 ms
  to read it back` when the add took nearly all of that, or `the sandbox
  did not confirm the cut within 2 s` (as when the cut is asked while a
  slow reading of the counters is under way: the cut waits for it, and
  so loses the grace; it never goes unenforced); an `nft` that `SIGKILL` did not end
  within 2 s is then named as left running (`the cut's nft (PATH): PID N
  had not ended ...`, on stderr and in the report's `message`; the line
  is at most 1024 characters, every control character in it is a space,
  and a PATH too long for it loses its middle to `…`, never the PID or
  the state), and playpen exits 1 when
  the command exited 0;
- with `--pass`, when a re-read finds a harmless edit: `the pass was edited
  (now sha256:...); nothing this run uses changed, so the command continues
  under the rules loaded at start. ...`;
- with `--pass`, when a re-read withdraws the approval: the reason (for
  example `the pass no longer permits anything (revoked): ...`, `the pass
  can no longer be read (io: ...)`, `the pass was edited and destination
  `web`, which this run uses, changed`), then `; the firewall now refuses
  all traffic but loopback; sending SIGTERM to the command (SIGKILL in 3
  s)`, or the same SIGKILL-at-once ending as at the end time;
- with `--live-drops`, while the command runs: `dropped: ADDR PROTO port
  N (not approved)` (no `port N` for other protocols; `dropped: ADDR
  PROTO, port not recorded (not approved)` for a record from the
  per-address set) for each of the
  first 8 new dropped destinations, then once `dropped: more than 8
  destinations; see the summary at the end`; after that, the same line with
  `(not approved; a new address)` for each of the first 8 addresses and
  protocols not seen before, then once `dropped: more than 8 further
  addresses; see the summary at the end`; and once at most `could not
  read the drop counter while the command runs: ...` (see
  `--live-drops`);
- with `--on-drop`, once, when a reading finds that a dropped packet has
  closed egress: the lines shown under `--on-drop`;
- at the end: with `--on-drop stop`, when playpen stopped the command,
  `stopped the command because a packet to an unapproved destination was
  dropped: ADDR PROTO port N (--on-drop stop)` (the `stop_reason`); how
  the command ended; then either `no packets to
  unapproved destinations were dropped`, or a block between lines of
  asterisks starting `WARNING: N packet(s) to UNAPPROVED destinations were
  dropped.` and `The command tried to reach places nobody approved:`.
  When `destinations` is complete and has at most 20 entries, the block
  has one line per destination: `ADDR PROTO port N: N packet(s)` (no
  `port N` for protocols other than TCP and UDP). Else it has one line per
  entry of `addresses`: `ADDR PROTO port N: N packet(s)` when one port has
  all its packets, `ADDR PROTO, K ports: N packet(s)` when K ports have
  all its packets, `ADDR PROTO, K ports and others not recorded: N
  packet(s)`, `ADDR PROTO, port not recorded: N packet(s)`, or `ADDR
  PROTO: N packet(s)` for other protocols; then a line for each
  destination whose address and protocol are not in `addresses`. A
  report without `addresses` has one line per destination. At most 20
  of these lines are printed, largest packet count first; then `and N
  more; the JSON report (--report FILE) lists every one`. Then, when
  `destinations_unlisted` is above 0 and a drop set is full: `N packet(s)
  have no port in the report: the per-port record is full for IPv4|IPv6|IPv4
  and IPv6 (it keeps the first 1024 destinations of each family)`; when
  `addresses_unlisted` is above 0 and a per-address set is full: `N
  packet(s) have no address in the report either: the per-address record
  is full for ... (it keeps the first 1024 addresses of each family)`;
  and `(destination breakdown is incomplete or inconsistent)` when packets
  are missing from a list and no full set explains it, or the listing is
  inconsistent. The block's line about a zero count with an incomplete
  breakdown is `the drop counter reads zero, but the destination
  breakdown is incomplete or inconsistent`;
  then, when `uncounted` is set, `the drop count is incomplete: WHY`;
  then, with `--on-drop`, when the cut tripped, `the firewall closed all
  egress at the first dropped packet (--on-drop cut|stop): DESTINATIONS;
  N packet(s) refused after that` (each part only when known), and with
  `stop`, when the command exited 0, `exiting with status 1: with
  --on-drop stop, a run whose cut tripped never exits 0`; with `stop`,
  when the counter could not be read at teardown, no reading found the cut
  tripped and the command exited 0, `exiting with status 1: with --on-drop
  stop, a run whose drop counters could not be read at its end never exits
  0: a dropped packet may have tripped the cut`;
  then, with `--fail-on-drop`, when the command exited 0 and playpen exits
  1: `exiting with status 1: --fail-on-drop and N packet(s) to unapproved
  destinations were dropped`, or `exiting with status 1: --fail-on-drop and
  packets to other hosts may have failed before the firewall could count
  them` (when `uncounted` is set), or `exiting with status 1: --fail-on-drop and
  the drop counters were unknown or unreadable, or inconsistent`, or
  `exiting with status 1: --fail-on-drop and playpen stopped the command`
  (no line when the check passes);
  then `N packet(s) refused after the approval ended` when that count was
  read and is not 0, or playpen stopped the command because the approval
  ended or the pass withdrew it; then, with `--capture`, `packet capture
  PATH: N bytes, sha256 HEX`.
- then, with `--report-contacts`: `the command contacted N approved
  destination(s); the report lists them in contacted`, followed by `(the
  list is incomplete or inconsistent)` when the record is truncated. When
  the record could not be read: `could not read the contacted
  destinations: WHY`.
- then, when the command looked up names that no `--host` maps: `The
  command looked up names that have no --host mapping:`, one line `NAME: N
  lookup(s)` per name (as shown in "Name lookups"), `(the list is
  incomplete: playpen keeps 256 names)` when names were left out, and
  `Each was answered "no such name". If the command needs one, map it
  with --host NAME=ADDR (ADDR must be approved).` When the record could
  not be read: `could not read the names the command looked up: WHY`.
- last, when the `--report` file was replaced while the command ran:
  `WARNING: the report file FILE was replaced while the command ran (WHY);
  playpen wrote its report there again, and exits with status N` (see
  `--report`).

### 4.2 Exit status of `run`

| Status | Meaning |
|---|---|
| the command's own status | the command ran and exited |
| 128 + N | the command was killed by signal N (including SIGTERM 15 or SIGKILL 9 sent because the approval ended, the pass withdrew it, or a dropped packet tripped `--on-drop stop`) |
| 2 | refused by policy before anything was built; nothing was run |
| 1 | the sandbox could not be built (nothing was run), or something failed after the command started; or the command exited 0 and `--fail-on-drop` failed, or `--on-drop stop` had tripped, or the `--report` file was replaced while the command ran, or the report could not be written |

When the `--report` file was replaced while the command ran (see
`--report`), playpen writes the report at its path again and exits 1 where
it would have exited 0. Any other status is kept: a command that exited 3
gives 3, and one killed by SIGTERM 143. The report's `playpen_exit_status`
holds the status playpen exits with.

Under `--profile native`, an ID that cannot be freed after the run does
not change the exit status either: the status says how the command ended.
After the workspace is removed, playpen waits up to 5 s until no process
runs as the run's IDs and no copy they own is left. When one still is,
playpen says so on stderr and in the report's `workload_ids.release_error`,
and the ID stays out of use until `playpen cleanup`, or a later native run
as it starts, finds nothing of it left (see "IDs under `--profile
native`").

A stdout that cannot be written never changes an exit status. The listing commands (`rules`, `plan`, `suggest`, `doctor`, `compare`, `help`) stop writing at the first failed write and exit with the status they would have had, normally 0. With `--format json` and no `--report`, `run` loses the report when stdout is closed (`EPIPE` or `EIO`), says so on stderr, and exits with the status it would have had.

With `--on-drop stop`, a run whose drop counters can no longer be read while the command runs is stopped as at a drop. That is when an `nft` listing was left running, and playpen starts no other; or when the readings have failed for at least 10 s, two or more in a row (an `nft` that exits with an error, prints what is not its JSON, or does not answer a listing within its 10 s, at every reading), and WHY is then `the readings have failed for N s: ` and the last reading's error. How soon that is depends on how they fail: about 10 s after the first failed reading when `nft` fails at once (readings come every 2 s), and up to about 22 s when `nft` does not answer, since each such listing fails only when it is killed at its 10 s deadline, and the second ends about 12 s after the first (the next reading's start and its own 10 s). Playpen says so on stderr at that moment, the report's `stop_reason` is `the drop counters could no longer be read (WHY), so a drop could not be seen (--on-drop stop)`, and the run never exits 0, as for a tripped cut: 143 when the SIGTERM ends the command, 1 if it exits 0 (the `--events-fd` stream has the reading's `denied_unreadable`, and no `stopping` record for it). With `--on-drop cut` or `--live-drops` the command runs on: after a listing left running playpen says on stderr that dropped destinations are no longer reported while it runs; readings that fail go on, and the first failure is the run's `denied_unreadable`.

With `--on-drop stop`, a run whose cut tripped never exits 0. That covers
a command that catches SIGTERM and exits 0 in its grace, and one that
ended before playpen learned of the trip: playpen exits 1, and the
report's `exit_code` keeps the 0. Any other status is kept, so a command
killed by SIGTERM gives 143 and one killed after the grace 137. The cut
counts as tripped when a reading found it or the `dropped` counter read
at teardown is above 0 (`egress_cut` is not null). A run with `--on-drop
stop` whose `dropped` counter could not be read at teardown, when no
reading found the cut tripped, cannot tell whether a packet tripped it, and
never exits 0 either: 1 when the command exited 0 (`dropped_error` says
why the counters could not be read, `egress_cut` is null, and the
report's `message` and the stderr summary say `with --on-drop stop, a run
whose drop counters could not be read at its end never exits 0: a dropped
packet may have tripped the cut`). With `--on-drop cut` the command's status
stands, tripped or not; `--fail-on-drop` still applies to both.

A command can itself exit with 1 or 2. To tell these apart, use
`--report`: `outcome` is `"ran"` when the command ran (and `exit_code`
holds its status), `"refused"` or `"not_started"` when nothing ran,
`"error"` when playpen failed after starting it. Messages for the
not-run cases always contain `nothing was run`.

### Offline HTTP fixture

With `--no-network --fixture FILE`, playpen reads a JSON object containing
`method`, `path`, `status` and a literal UTF-8 response `body`. GET, POST,
PUT, PATCH and DELETE are supported. Requests must match the path exactly,
including the query string. Unmatched routes return 404. The recipe and
fixed-length request body each have a 64 KiB limit; request headers have
an 8 KiB limit. Chunked uploads and HTTP upgrades are outside this protocol.
A bodyless response status (204, 205 or 304) requires an empty body.

The helper binds the sandbox loopback interface and reports its port
before the client can exec. The client receives the base URL in
`PLAYPEN_FIXTURE_URL`. Invalid configuration or failed readiness prevents
launch. The helper inherits the workload restrictions, runs as a separate
process under namespace init and ends with that namespace. If the helper
dies mid-run, the client sees the ordinary local connection failure.
Preview and pin include the fixture contents. See the README for a curl example.

### Name lookups

A DNS stub listens on 127.0.0.1 port 53, UDP and TCP, in the sandbox's
network namespace, from before the command starts until it has ended. It
is the only nameserver in the generated `/etc/resolv.conf`, and the
generated `/etc/nsswitch.conf` has `hosts: files dns`, so the system
resolver asks it after `/etc/hosts` (section 7). It reads the question of
each query and nothing else:

- a `--host` name: `NOERROR`, with the name's IPv4 addresses for type A,
  its IPv6 addresses for type AAAA, both for type ANY, and no records for
  any other type or for a class other than IN and ANY. Records have TTL 0.
  A UDP reply that would exceed 512 bytes has no records and the TC flag,
  so the client asks again over TCP;
- every other name: `NXDOMAIN` ("no such name");
- a message that is not one query with one question (an uncompressed name
  of at most 255 bytes): `FORMERR`; another opcode: `NOTIMP`; a response:
  no reply. None of these is recorded.

The stub forwards nothing, keeps no cache, and sends nothing but replies to
the sandbox's loopback. It keeps at most 16 TCP connections and closes one
that is idle for 5 seconds.

It records up to 256 distinct names, each with the number of queries for
it and whether `--host` maps it. A name after the 256th is not kept and
sets `truncated`. A name is shown lower-cased, its labels joined by `.`;
a byte in a label other than a letter, digit, `-` or `_` (a `.` in a label
too) is written `\DDD` in decimal (`\027` for ESC); the root is `.`. If
the result is longer than 253 bytes, it is cut to at most 250 bytes, never
inside a `\DDD`, and ends in `...`. So a name never holds a control byte.
At teardown the stub sends the record to C, which sends it to P (section
5). P checks each name again and drops any entry it would not show.

### Supervisor lifecycle events

`run --events-fd N` accepts an inherited pipe writer above stderr. It refuses
a regular file (`3>events.jsonl`), a terminal and a socket, exits 2, and
says so with the workaround `3> >(cat > events.jsonl)`. On a pipe, each
write is of whole records and at most `PIPE_BUF` bytes, which is atomic, so
a record is never split. playpen never waits for a slow reader while the
command runs: the pipe is non-blocking, and records the pipe cannot take
yet wait in playpen until the reader makes room (below). A file would give
no such limit on its size and no way for playpen to know that a reader
keeps up. Close the
caller's copy after spawning. Read newline-delimited JSON until EOF. For
example, with Bash process substitution:

```bash
playpen run --events-fd 3 --no-network -- printf hello 3> >(jq -c '{seq,event,details}' >&2)
```

Version 1 records have `version`, a sequence number starting at 1, `event`
and `details`. Ignore unfamiliar fields. Buffer partial lines until a newline.
A validated request emits `validated`; `starting` is immediately before the
supervisor releases the workload. `stopping` carries `reason` of `expiry`,
`pass_withdrawn` or `drop` (a dropped packet tripped `--on-drop stop`; it
comes after that packet's `denied` record), and `egress_closed`: true when the firewall confirmed the
cut before SIGTERM, false when the command is killed at once because it
did not (section 4.1, `--until`). `denied` carries `address`, `protocol`,
`port` (null for protocols other than TCP and UDP) and `packets` (the count
at the reading that found it) of a destination the firewall dropped packets
to, and `record`: `"destination"` from the per-port drop sets, or
`"address"` from the per-address sets when the family's drop set is full
(`port` is then null, for every protocol). One record per destination,
while the command runs, within about 2 seconds of its first dropped
packet ("Drops while the command runs", 4.1, says which destinations
have none). A run has at most 4096 (each of the four sets holds 1024). They come between `starting` and
`terminal`, and a `stopping` record can come before some of them. The
report's `dropped` remains the complete record. With `--events-fd` the
drop counter is read while the command runs; the records are the same
with or without `--live-drops` or `--on-drop`. `--on-drop cut` adds no
record: its trip is the first `denied` record. `terminal` carries the outcome, startup
evidence, child exit/signal, wrapper exit and drop assertion. A policy
refusal can emit just the terminal record. Pre-parse errors and an invalid
descriptor have no stream.

The supervisor sets the supplied pipe writer nonblocking. A record that
finds the pipe full waits in a queue of at most 1 MiB in the supervisor,
with the records after it, and they go out in order as the reader makes
room; the supervisor's event loop watches the pipe for room while records
wait. A run makes at most 4096 `denied` records (about 140 bytes each, under
256) and a few lifecycle records, so the queue holds all of them: a reader
that is slow, or stops for a while, loses nothing while the command runs. A
port sweep's burst (1024 records, about 140 KB) is more than a default
64 KiB pipe, and much more than the 8 KiB pipe of a user over
`/proc/sys/fs/pipe-user-pages-soft`. After the terminal record playpen waits
at most 5 seconds for the reader to take what is still queued, then closes
the stream and exits; a reader that takes nothing for that long gets EOF
without the rest. So a stuck reader delays playpen's exit by at most 5
seconds, and only when records are still queued. The stream is also closed
at once, with the queued records lost, when the queue would pass 1 MiB (not
expected: the records of a run fit) or a record would pass `PIPE_BUF`, and
when a write fails other than for a full pipe (the reader has gone). In
every case the reader gets whole records without a gap, then EOF. A missing
terminal record, a sequence gap or a partial final line means the stream is
incomplete. The report's `dropped` stays the complete record of drops. An
event reader can disappear without delaying supervision.

### The pass broker (`--pass-broker`)

`run --pass FILE --pass-broker` gives the command one Unix socket. Through
it, the command reads the pass and spends from the pass's ceilings. playpen
does the reads and the writes. The command gets no write access to the
pass, its ledger, the hallpass witness or the state directory. DESIGN.md,
"The pass broker", says why.

**What changes in the run.**

- The broker is a process on the host: a child of playpen, outside every
  namespace of the sandbox, with the caller's uid. It starts before the
  sandbox and ends after it.
- The socket is `pass-broker.sock` in a new directory in
  `$XDG_RUNTIME_DIR` (else the temporary directory). The directory has mode
  0700 and the caller owns it. The socket has mode 0600. playpen removes
  both when the run ends. The command's environment has the path as
  `PLAYPEN_PASS_BROKER`.
- The socket is the only path the broker exposes. It is bound into place
  inside, as with `--expose`. Landlock lets the command connect to it and
  to no other host socket.
- Under `--profile native` the command runs as a subordinate user ID, and
  the host-side socket, which answers the caller only, is not in its
  private root. The broker listens on a second socket for that run alone:
  `run/pass-broker.sock` in the same directory (the `run` directory mode
  0711, the socket 0666), bound read-only into the private root at
  `/run/playpen`, where `PLAYPEN_PASS_BROKER` points
  (`/run/playpen/pass-broker.sock`). What keeps it from other users and
  runs is where it lies: the caller's 0700 directory on the host, and only
  this run's private root. It also answers only the command's user ID (the
  caller's with `--identity caller`). The host-side socket keeps answering
  the caller only. Nothing of
  `$XDG_RUNTIME_DIR` is in the private root. The start line names the
  socket as the command sees it and its host path; the report's `socket`
  is the path the command sees.
- The hallpass state directory is the one hallpass would use in playpen's
  environment: `$XDG_STATE_HOME/hallpass`, else
  `$HOME/.local/state/hallpass`. playpen creates it (mode 0700) when it is
  not there. It refuses a directory that is a symbolic link or that others
  can read or change. Inside, an empty read-only tmpfs is mounted over it,
  unless `--hide` or the mount layer hides it already. A state directory
  that is or holds the working directory, or that is inside an `--expose`
  path, is refused (exit 2, nothing was run).
- The pass and its ledger stay `/dev/null` (or hidden with their
  directory). The pass's directory stays hidden or read-only (4.1).
  `--pass-broker` with `--pass-dir-writable` is a usage error (exit 2).
- The broker opens the state directory at start and keeps it open, as it
  keeps the pass's directory open. Every hallpass call goes through those
  two open directories. The command cannot move either, or any directory
  above them (4.1, "The pass inside the sandbox"). When one is moved on
  the host anyway, the broker refuses every spend (`pass-moved`,
  `state-moved`), and playpen stops the run as for a moved pass
  directory. The stop message, in the summary and the report's
  `stop_reason`, says where the held directory is now.
- The broker re-reads the pass every `--pass-recheck-ms` (2 s by default),
  as the supervisor does, and judges it in the same way.
- The start line has two more clauses: `pass broker: SOCKET
  (pass-broker-v1, in PLAYPEN_PASS_BROKER; hallpass REV12); the only path it
  exposes. ...` and `hallpass state directory: DIR (hidden from the
  command; the broker writes the witness there)`. The `host Unix sockets:`
  clause says `none reachable but the pass broker's` (or `only the exposed
  ones and the pass broker's`). When the pass has ceilings, one more NOTE
  says that the broker counts only what the command asks it to spend.
- The report has `pass.broker` (section 4.5).
- The plan has `pass_broker`: `{"protocol": "pass-broker-v1",
  "hallpass_revision": REV, "state_directory": DIR}`, only when the option
  is given. `plan` creates nothing.

**Capability check.** `playpen version --format json` has `"capabilities":
["pass-broker-v1"]` and `"hallpass_revision"`. The revision is the full
hallpass commit that the published hallpass crate this build links was built
from (the `git.sha1` of the crate's `.cargo_vcs_info.json`, for the version
locked in `Cargo.lock`); it names the ledger format the broker writes.
Inside the sandbox, `hello` gives both again. A client must fail closed. When
`pass-broker-v1` is not listed, when `PLAYPEN_PASS_BROKER` is not set, or
when `hallpass_revision` is not the one it expects, the client must not run
and must not spend in another way.

**Wire format.** A `SOCK_STREAM` Unix socket. Each request is one JSON
object on one line, ending in `\n`. Each request gets exactly one reply,
one JSON object on one line, in order. A client can open several
connections at once. Each connection is served on its own thread. A `watch`
request turns its connection into an event stream (below).

Every request has `op` and can have `id` (any JSON value), which the reply
repeats. Every reply has `op`, `command`, `result` and `warnings`. A field
that the operation does not take is refused (`usage`). So no request can
name a pass, a ledger, a state directory or any other file. The broker
spends only from the pass playpen was started with, and the witness is
always the one in the state directory above.

`result` is one of:

| `result` | meaning |
| --- | --- |
| `ok` | a read was answered |
| `allowed` | a spend was recorded in the ledger and the witness; `seq` (or `units[].seq`) is set |
| `would-allow` | a `dry_run` spend would be allowed; nothing was recorded |
| `refused` | hallpass or the broker refused a spend; nothing was recorded |
| `error` | the request failed; `error.recording` says what it left in the ledger |
| `found`, `not-found`, ... | `receipt` only: the `result` of hallpass |

An `error` reply mirrors `hallpass --format json`. `error` is `{"code",
"recording", "seq", "ledger", "message", "line", "last_line"}`, and
`problems` lists the problems of an invalid pass. `error.recording` is one
of:

- `recorded`: the debit is in the ledger, but the witness was not updated
  (`witness-not-updated`);
- `uncertain`: the append possibly happened (`ledger-append-uncertain`);
- `not-recorded`;
- null, when hallpass cannot say (for example an `io` error during a
  spend).

After `recorded`, `uncertain` or null, do not retry. Reconcile first with
`receipt` or `verified-ledger`. The broker's own error codes are `usage`
(invalid JSON, a missing or extra field, a bad value), `unknown-op`,
`line-too-long`, `too-many-connections` and `peer-refused`. All are
`not-recorded`.

A refusal that the broker makes itself (not hallpass) has `"source":
"broker"`, `refusal: {"code", "message"}`, `seq: null`, `charges: []`,
`units: []` and `committed: 0`. Its codes:

| code | when |
| --- | --- |
| `revoked`, `expired`, `not-yet-valid` | a re-read found the pass so; for the rest of the run |
| `narrowed` | a re-read found a destination in use removed or changed, or another edit that stops the run (4.1); for the rest of the run |
| `pass-unreadable` | a re-read could not read or validate the pass; for the rest of the run |
| `pass-stale` | the last re-read that found the pass good began more than 7 s ago (a filesystem that stopped answering). The broker first asks for a new one and waits 0.5 s for it; if the 7 s pass only while it prepares the spend, it refuses without asking, and the next spend asks. Until a new re-read finds the pass good, after which spends go on |
| `pass-changed` | for this spend only; ask again. The pass on disk is not the one the broker last judged, or not the one of the request's `digest`: a re-read did not judge the edit within 0.5 s, the pass changed again while the spend was tried, or the pass has another digest than the request gives |
| `pass-moved` | the pass's path no longer leads to the directory playpen opened |
| `state-moved` | the state directory's path no longer leads to the directory playpen opened |
| `stopping` | playpen is stopping the command (end time, pass withdrawn, `--on-drop stop` at a drop or when the drop counters can no longer be read, a failed private terminal); under `--profile observed-native` also when the observer service ends the run. |
| `ledger-line-too-long` | under `--profile observed-native` only: the ledger line hallpass would write for the request could be longer than `limits.max_ledger_line_bytes` (4096), the most of a write the observer reads whole; nothing was recorded |
| `outside-start-pass` | under `--profile observed-native` only: the pass as playpen verified it at the start does not allow a target of the request (or requires a target the request lacks), although the pass as it is now may; nothing was recorded |

The list can grow without a new protocol version. A client goes by
`result`: `refused` means nothing was recorded, whatever the code. It must
treat a code it does not know as a refusal, and a `result` it does not know
as not allowed. A code is for telling the user why, and for choosing whether
to ask again: a code marked "for the rest of the run" never gives way to an
allowed spend.

Under `--profile observed-native` the broker is the run's registered helper
(bn-285i; plan §14.29). The observer judges each of its ledger writes from
the line written, against the pass as it was at the start, and only from a
line it captured whole; so the broker refuses what it could not judge, as
the last two codes say. Once the observer revokes the run's broker
authority (its response to a violation), the kernel refuses the broker's
writes in the ledger's directory: a spend then fails with hallpass's error
for a ledger it could not write (`recording: not-recorded`), and the
broker, told by playpen, refuses later spends with `stopping`. The kernel
refuses writes, not truncation: a revoked broker can still cut the ledger
back (hallpass rolls a refused write back to the length it had), and
neither a store through a shared mapping of the ledger, a write through a
hard link of it in another directory, nor a file renamed into the
directory is captured or refused. The observer relies on the broker, which
uses none of these but the rollback, being trusted (plan §14.29). The
response's journal says `revoke status=confirmed` only once the kernel has
matched one of the broker's writes to the ledger's directory; before that,
`status=unknown reason=ledger-unmatched`. As it ends, the broker writes
one line to an unnamed file in the ledger's directory, giving the ledger
lines it appended. A run whose broker's writes the kernel never matched
to that directory reads `incomplete` (`gap-helper-unmatched`). So does a
run with fewer records of ledger writes than the broker says it appended
(`gap-helper-appends-unseen`), with more than it says
(`gap-helper-lines-uncounted`), or with no such line
(`gap-helper-count-missing`). The line counts even when its write fails
for want of room: the observer reads it from the bytes the write asked to
write. Neither reads clean (plan §14.33). playpen holds the broker stopped
(`SIGSTOP`) while the observer registers its threads, and continues it
before the command starts.

Between two re-reads, hallpass still reads the pass again under its lock on
every spend, and records nothing unless the pass has the digest the broker
last judged good. When it does not, the broker re-reads it at once and
waits up to 0.5 s for that, no ledger lock held; spends that come together
share a re-read. If the edit stops the run (4.1), the spend and every later
one are refused with the re-read's code (`narrowed`, `revoked`, ...). If it
does not, the spend is tried once more, under the edited pass. The first
try recorded nothing, so a `caller_ref` is as new to the second as it was
to the first. Otherwise the refusal is `pass-changed`. So no spend is
recorded under an edit that stops the run. (Up to 0.2.1, spends went on
until the next re-read after an edit hallpass does not judge itself, such
as a changed owner.) An expired pass is refused by hallpass itself.

One spend can still be recorded after such an edit, with the digest of the
pass as it was: the one hallpass was already deciding when the edit was
saved. hallpass decides one request at a time, under its lock, so that is at
most one request over all connections together. A `spend-batch` counts as
one request, with all its calls (up to 1024 units). hallpass has read the
pass by then, but still has the ledger to read and the entry to write, so a
long ledger or a slow disk makes that moment longer.

The 7 s of `pass-stale` run from the start of a re-read, on
`CLOCK_BOOTTIME`: they go on while the host is suspended, and while the
broker or playpen is stopped (SIGSTOP). A broker that wakes with an older
re-read makes a new one before it takes a spend.

Once playpen is stopping the command, the broker refuses every spend it has
not yet given to hallpass, whether or not its re-reads answer. One that
hallpass already has cannot be called back: it is decided by the pass as
hallpass reads it, and may still be recorded, up to the broker's end. Its
reply says so as any other. A `spend-batch` is one ledger line, so it is
recorded whole or not at all.

**Operations.**

- `hello` (no fields). Reply: `protocol` (`pass-broker-v1`),
  `playpen_version`, `hallpass_revision`, `capabilities` (the eight
  operations), `file` (the pass as playpen verified it), `state_directory`,
  `recheck_ms`, and `limits`: `max_line_bytes`, `max_connections`,
  `default_lock_timeout_ms`, `max_lock_timeout_ms`, `max_batch_units`
  (1024), `max_targets` and `max_ledger_line_bytes` (4096 under
  `--profile observed-native`, null otherwise).
- `pass` (no fields). The broker reads the pass now, through the directory
  playpen opened. Reply: `file`, `text` (the exact bytes, as a string; parse
  it with `hallpass::Pass::parse`), `digest` (`sha256:` of those bytes),
  `pass_id`, `state` (`valid`, `revoked`, `expired` or `not-yet-valid`),
  `window` (as `hallpass status`: `state`, `valid_from`, `valid_until`,
  `seconds_remaining`, `seconds_until_open`, `seconds_since_end`,
  `revoked_reason`), `withdrawn` (null, or the broker's refusal `{"code",
  "message"}` that every spend now gets; `pass-stale` can give way to
  null), `stopping` (bool) and `error` (null). When the pass cannot be read,
  `result` is `error`, `error` is the hallpass error, and `text`, `digest`,
  `state` and `window` are null.
- `watch` (no fields). The first reply is a `pass` reply with `"command":
  "watch"` and `"event": "current"`. After it, the connection carries only
  events, one JSON line each. The broker ignores what the client sends.
  Every event has `op: "watch"`, `event`, `digest`, `pass_id`, `state`,
  `window`, `text` (the new bytes), `error`, `message` and `at` (RFC 3339
  UTC), so the client needs no other request. `event` is one of:
  - `pass`: the pass has a new digest and the run continues (the edit
    changed nothing this run uses);
  - `revoked`, `expired`, `not-yet-valid`: the pass is no longer valid;
  - `narrowed`: an edit removed or changed a destination in use, or stops
    the run for another reason;
  - `unreadable`: the pass cannot be read (`error` says why);
  - `moved`: the pass's path no longer leads to the directory playpen
    opened;
  - `state-moved`: the state directory's path no longer leads to the
    directory playpen opened;
  - `stopping`: playpen is stopping the command; `message` says why. When
    a re-read of the pass is the cause, the broker's own event for it comes
    first if its re-read answers within 0.5 s. If not, `stopping` comes
    first, with the last snapshot the broker has, and the other event
    follows if the re-read answers before the broker ends. (Up to 0.2.1,
    `stopping` waited for the re-read however long it took, and the broker
    took spends meanwhile.)

  The broker sends an event once for each finding and digest. A watcher
  that does not read is dropped after 64 queued events. The stream ends
  when the run ends.
- `block-spend`: as `hallpass spend --pass FILE --charge COUNTER=N`, one
  charge (`Hallpass::spend`). Without `to` it writes a plain spend line.
  With `to` it writes a `debit` line that records the checked targets, and
  the reply has that `receipt` (hallpass 0.2.0 always records checked
  targets). Fields: `counter` (required), `n` (default 1), `to`
  (one `ADDR:PORT/PROTO[@NAME]` or a list), `name`, `digest` (refuse, as
  `pass-changed`, unless the pass still has it and a re-read has judged it;
  the broker makes one if needed), `duration` (seconds the window must stay open),
  `note`, `dry_run` and `lock_timeout_ms`. Reply: the reply of `hallpass
  spend --format json`, key for key: `command: "spend"`, `result`, `file`,
  `digest`, `pass_id`, `now`, `test_clock` (false), `charges` (each
  `{"counter", "n", "total", "spent", "remaining", "projected_spent"}`),
  `counter`, `n`, `total`, `spent`, `remaining`, `projected_spent`, `seq`,
  `note`, `targets` (each `{"target", "name", "label"}`), `refused_target`,
  `target`, `name`, `label`, `receipt` (null without `to`; after a commit
  with `to`, `{"caller_ref": null, "targets"}`), `refusal` (`{"code",
  "message"}`), `reference_evidence` (null) and `warnings`.
- `referenced-spend`: as `hallpass spend --pass FILE --charge COUNTER=N
  ... [--caller-ref REF]`, one debit (`Hallpass::spend`).
  Fields: `charges` (required, a list of `{"counter", "n"}`; `amount` is
  accepted for `n`, but not both; default 1), `to`, `name`, `digest`,
  `duration`, `note`, `caller_ref`, `require_new_ref`, `dry_run` and
  `lock_timeout_ms`. `record_target` is deprecated and has no effect: it
  is still accepted, but the checked targets of a spend with `to` are
  always recorded in its receipt. Every accepted request records one
  debit: a request with one charge, no `caller_ref`, no
  `require_new_ref` and no `to` is refused as a `usage` error and records
  nothing, because hallpass 0.2.0 would write it as a plain spend line
  with no receipt (use `block-spend` for that). Reply: as `block-spend`, with `receipt`
  (`{"caller_ref", "targets"}`) after a commit, and `reference_evidence`
  for a duplicate or inconclusive reference.
- `spend-batch`: `Hallpass::spend_batch`, all or none. Fields:
  `counter` (required), `units` (required, 1 to 1024, each `{"caller_ref",
  "to"}`; `to` is optional and is one target), `digest`, `duration` and
  `lock_timeout_ms`. Every unit charges 1 from `counter`, requires a new
  caller reference, and records its target when it has one. Reply:
  `command: "spend-batch"`, `result` (`allowed` or `refused`), `file`,
  `digest`, `pass_id`, `now`, `test_clock`, `counter`, `total`,
  `spent_before` (the durable total before the batch), `spent` (after it;
  the same on a refusal), `remaining`, `requested` (N), `committed` (N on
  success, 0 on a refusal), `projected_spent` (`spent_before` + N),
  `refused_unit` (1-based, on a refusal), `refusal`, `reference_evidence`,
  `units` and `warnings`. On success `units` is in request order, each
  `{"caller_ref", "seq", "labels", "receipt"}`; on a refusal it is empty.
  The fields follow hallpass's `SpendBatchOutcome`; `counter`, `total`,
  `spent` and `remaining` are its balance for `counter`.
- `receipt`: as `hallpass receipt FILE --caller-ref REF`
  (`hallpass::evidence::lookup_receipt`). Fields: `caller_ref` (required)
  and `lock_timeout_ms`. Reply: the receipt report of hallpass (`pass_id`,
  `caller_ref`, `result`, `match_count`, `matches`, `truncated`,
  `adoption_count`, `reconciled_at`, `witness`, `warnings`), with
  `command` and `file`.
- `verified-ledger`: as `hallpass ledger show --pass FILE --format json`
  (`Hallpass::ledger`): the whole chain verified and compared with the
  witness. Fields: `counter`, `tail`, `since` (as `--counter`, `--tail`,
  `--since`; the whole chain is verified in every case) and
  `lock_timeout_ms`. Reply: `command: "ledger"`, `file`, `ledger`,
  `exists`, `pass_id`, `digest`, `counter`, `shown`, `verified` (true),
  `witness` (`matches`, `fresh`, `extended`, `missing`, ...), `moved_from`,
  `entries`, `adoptions`, `reference_reconciliations`,
  `unreconciled_adoption`, `totals` and `warnings`. A chain that does not
  verify is an `error` (`ledger-corrupt`, `ledger-changed`,
  `ledger-missing`, ...). The reply's pass (`pass_id`, `digest`, the
  ceilings in `totals`) is the one the ledger was verified against: the
  broker reads the pass, the full ledger, then the pass with the ledger's
  summary again, and answers only when all three agree. Otherwise it
  answers an `error` with `recording: "not-recorded"` and the code
  `pass-changed-while-read` (the pass was replaced in between) or
  `ledger-changed-while-read` (a spend was recorded in between); ask
  again. Use it to reconcile after an `uncertain` outcome,
  and to refuse accounting that has adoptions or does not match its
  witness.

Every path in a reply is the host path that playpen verified, never the
`/proc/self/fd` path the broker reads through.

**Locks and limits.** Spends wait for the witness and ledger locks of
hallpass, which every hallpass process on the host shares. So spends from
the command, from other runs and from host tools all count against one
ceiling, in one order. `lock_timeout_ms` limits the wait (default 10000, at
most 60000). A timeout is the `lock-timeout` error, `not-recorded`. For a
spend tried twice because the pass was edited (above), the limit is for
both tries together, and the broker's re-read between them, up to 0.5 s,
counts against it. If none of it is left, the second try is still made, and
fails at once if a lock is taken. A
request line is at most 1 MiB, newline included. A longer one gets
`line-too-long`, and the broker closes the connection. It first reads on to
that line's end, and drops that and whatever the client has already sent
after it, so that the client gets the reply and then an end of file. It
reads at most 1 MiB more and for at most 1 s in all, and does not wait for
the client to stop or to close: one still sending then can get a connection
reset after the reply. The broker serves at most 64 connections at once. One
more gets `too-many-connections` and is closed. A client that connects and
sends nothing, or waits for a lock, holds only its own connection. A peer
with another uid (`SO_PEERCRED`) gets `peer-refused`: on the host-side
socket any uid but the caller's, on a native run's own socket any uid but
the command's.

**Example session** (`socat - UNIX-CONNECT:"$PLAYPEN_PASS_BROKER"`, replies
shortened):

```text
> {"op":"hello","id":1}
< {"op":"hello","id":1,"command":"hello","result":"ok","protocol":"pass-broker-v1","hallpass_revision":"c49daca22181193d5b0299a6767336c96d3707f8","capabilities":["hello","pass","watch","block-spend","referenced-spend","spend-batch","receipt","verified-ledger"],...}
> {"op":"referenced-spend","charges":[{"counter":"calls","n":1}],"to":"192.0.2.1:9101/tcp","caller_ref":"job-1","require_new_ref":true}
< {"op":"referenced-spend","command":"spend","result":"allowed","seq":2,"spent":3,"remaining":3,"receipt":{"caller_ref":"job-1","targets":[{"target":"192.0.2.1:9101/tcp","name":null,"label":"web"}]},...}
> {"op":"block-spend","counter":"calls","n":5}
< {"op":"block-spend","command":"spend","result":"refused","seq":null,"refusal":{"code":"ceiling-reached","message":"..."},...}
```

### The hostile preview (`--profile hostile-preview`)

Experimental (bn-372v). `playpen run --profile hostile-preview
--experimental-hostile-preview ... -- COMMAND` runs the command in a
disposable Firecracker guest. Without `--experimental-hostile-preview` the
profile is refused (exit 2), and the refusal names it; the opt-in,
`--accept-weaker-vmm`, `--export` and `--artifacts` are refused with any
other profile. Every report of the profile carries `hostile.label:
"experimental"`. It claims no protection against a VMM or KVM exploit.

**Images.** The guest kernel and root image are `vmlinux` and
`rootfs.ext4` in `$XDG_CACHE_HOME/playpen/guest` (else
`~/.cache/playpen/guest`). Their SHA-256 must equal the `output` pins of
`packaging/guest/guest.lock`, which playpen compiles in. A missing or
different image is refused with a message that names the directory, the
pins, `packaging/guest/build-guest.sh` and `playpen hostile install-guest`.
A cache path that is not UTF-8 refuses the run before anything is run.
`playpen hostile install-guest DIR` installs the two from DIR (what
`build-guest.sh build` wrote): each is copied into a new file beside its
place, synced, hashed from that file, and renamed into place only when both
equal their pins; otherwise it exits 2, names the file and both digests, and
installs nothing (plan 14.18, "Installing the guest images"). The images
are mode 0444 whatever the umask. A run holds a shared lock on the
directory from its check of the images until it hashes them after the VMM,
and `install-guest` exits 2 and installs nothing while any run holds it,
naming the holder. The lock holds off `install-guest` only; a change by
any other writer is caught by the hash after the VMM, which fails the
run. A run that finds an install's lock says so and waits for it at most
30 s, then refuses. A run refuses an image that is not a regular file of
the operator's, writable by no one else, with one link. `playpen
hostile install-guest --download [--url URL]` downloads the two with
`curl` over HTTPS only (redirects too) from this playpen's release,
`https://github.com/bobisme/playpen/releases/download/vVERSION/NAME`
(VERSION its Cargo version), or from `URL/NAME`; a URL that is not
`https://`, or that holds a user name or password (never printed), exits
2 before anything is asked, and `--url` with DIR is a usage error. It
works only once the release of its own version carries the images; until
then it fails and advises building them. It reads no more of each
than its pinned size (the lock's `output` line gives SHA-256 and size)
plus one byte, into a new directory of its own in the cache's `playpen`
directory. It exits 2 for an image larger or smaller than its pinned
size and 1 for a failed transfer, a stalled one (under 1 KiB/s for
30 s) included. `curl` dies with playpen; a killed download leaves its
directory, which the next download removes. Then it installs that directory with
the code of `install-guest DIR`, pin check included, and removes it.
Nothing is installed unless both images were downloaded whole and match
their pins (plan 14.18, "Downloading the guest images"). A run downloads
nothing. Firecracker is the verified copy that
`playpen hostile fetch` fetches
(`$XDG_CACHE_HOME/playpen/firecracker/v1.18.0`): each run copies it into
its own directory from the verified file. The kernel, root image,
Firecracker, the run's input image and its request image are hashed
before the run and after it, and a change fails the run.

**The VMM's identity.** The VMM runs in the VMM jail with an ID from the
caller's subordinate range, taken from the same allocator as a native run's
(`playpen cleanup` frees a killed run's ID), when that ID can open
`/dev/kvm` (`kvm_access`). Otherwise the run is refused, with the cause and
the fix, unless `--accept-weaker-vmm` admits the caller-mapped VMM, which
runs with the caller's own IDs and groups in the same jail and is labelled
`weaker: operator identity`. `hostile.kvm` reports the mode and why. The
TAP and the vsock directory belong to the VMM's IDs in subordinate mode,
and to the caller's (0 in the run's user namespace) in caller-mapped mode;
the VMM is refused a TAP of the other mode. The jail limits core dumps to
1 byte (`RLIMIT_CORE` 1, so a piped core handler never runs). Once its
Landlock domain and system call filter are in place, and before the VMM
runs, the jail checks both as the VMM's IDs: a regular file made in the
vsock directory, a TCP socket bound to port 0 and a UDP socket connected
to 192.0.2.1 port 9 must each be refused by Landlock (`EACCES`);
`TUNSETPERSIST` and `PR_SET_PDEATHSIG` by the filter (`EPERM`), and an
x32 `getpid` by its x32 rule (`ENOSYS`). No probe sends a packet or
changes the jail. The jail starts no VMM otherwise, and the run fails
with what the check saw; `hostile.vmm_jail_checked` records `landlock
EACCES tcp-bind EACCES udp-connect EACCES tunsetpersist EPERM pdeathsig
EPERM x32 ENOSYS`. Landlock's scopes are not probed.

**What the guest has.** 512 MiB and 2 vCPUs. The VMM's leaf has
`memory.max` 768 MiB and `pids.max` 128. Every drive is read-only and bound read-only:
the root image; the run's request (the command, its environment and
directory, the exports); and, with `--workspace-copy DIR`, a per-run ext4
image of `DIR`, mounted read-only at `/run/input`, which is then the
command's directory. The source is checked as native checks a
workspace source: not your home or a directory holding it (the account's
home and `$HOME`, through links), not `/` or a directory the private root
makes. It must also not overlap a directory the run writes into (the
run directories under the cache, where the input image is built, and the
runtime directory): the source is checked before anything of the run is
made, and again on the directories as made, just before the copy.
`--env NAME=VALUE` and `--env NAME` set the guest
command's environment. Before boot, playpen reads back the VM config it
wrote and refuses any key but the boot source, drives, machine config, one
network interface (ID, MAC and TAP only) and vsock, so MMDS (VM-05),
snapshots, a logger, metrics, balloon and entropy devices are off by
construction. It also refuses a writable drive, a drive not bound
read-only, any writable bind, and Firecracker arguments other than
`--no-api --config-file /vm.json --level Warning`, so there is no API
socket. A refused config ends the run before the VMM starts. The vsock
socket paths must fit a socket address (107 bytes); the vsock directory is
`$XDG_RUNTIME_DIR/playpen-hostile-*`.

**Network.** The guest has `192.0.2.2/30` on `eth0`, the host side
`tap0` `192.0.2.1`, in the run's own network namespace, with pasta as the
uplink. The forward gate takes the approval's IPv4 grants. A packet to anything
else is dropped and counted in `dropped`. At the approval's end (`--until`,
the pass's window) the gate's own time rule ends the grants (`late`), and
playpen cuts all egress (`cut`) as it does when it is stopped (SIGINT,
SIGTERM, SIGHUP, SIGQUIT) or a selected grant is withdrawn from the pass;
2 s later it kills the VMM. The cut fails closed: within 1.5 s nft must
add the cut and a read-back of the cut set must show the cut mark itself
(an nft that exits 0 without adding it is a failure). Each nft runs in a
process group of its own, its output is read without blocking, one chunk
per pass with the deadline checked every pass, and a stream is closed
unread once it holds 64 KiB (a writer that goes on gets EPIPE or SIGPIPE;
an error message carries at most 1024 characters of it, control characters
escaped). Its group is killed when it exits or times out,
so a descendant holding its pipes neither blocks the supervisor nor
outlives the call. A cut that fails kills the VMM at once; if the supervisor has not answered the cut within 0.5 s, playpen
kills the VMM's leaf itself. Without `--until` nothing else would stop
the guest reaching its grants. `hostile.stop_asked_at`, `cut_error`,
`cut_timed_out`, `stop_to_kill_s` and `stop_to_vmm_gone_s` (left out when no
VMM had started) record it, and
such a run fails. If the supervisor stage has not finished 10 s after a
stop, playpen kills it (and with it the run's PID namespace), reads its
pipe for at most 2 s more, and reports the run failed and not cleaned. The stop signals are blocked and read from a
signalfd made before anything of the guest starts; when it cannot be
made, the run is refused and cleaned up, never run unstoppable.

With `--pass` the gate also needs a lease: it forwards nothing, in either
direction, unless its set `lease` holds the run's mark, whose element has
a timeout. Those two rules come after the end rules and before every accept,
open connections' included, and count the guest's packets in `lapsed`. The
pass is re-read every 2 s, counted from start to start, in a child process,
so playpen never waits on the pass's filesystem and goes on answering its stop
signals. A re-read that finds the pass good, complete and with exit
status 0, renews the lease to 7 s after that re-read's **start**, a time
taken before the child is made. The supervisor stage sends the renewal to
the kernel as one netlink transaction, which replaces the element; it
cannot renew one that has expired. A renewal that reaches the kernel more
than 0.1 s late is sent again, worked out anew, at most three times, and then
the stage kills the VMM and cuts. So the network closes at most 7.1 s after
the start of the last re-read that found the pass good, by the kernel,
whatever playpen does. The exception needs signals only the user or root can send, with
playpen stopped and the supervisor stage stopped at exact moments:

- Twice: up to 12.1 s. The first stop, between the stage's clock and its
  send, can last what the older lease has left, or the kernel refuses the
  renewal: 5.1 s at most, as re-reads begin 2 s apart and that lease ends at
  most 7.1 s after its own began. So a timeout of up to 7 s starts up to
  5.1 s late: 5.1 + 7. The second stop keeps the stage from correcting it. If
  that stop falls inside the correction instead, the stage runs again before
  the late lease ends, finds the end it was asked for passed, and kills the
  VMM at once, before it cuts.
- Three times: up to 14 s, however long the first stop is. A correction
  worked out A seconds after the re-read's start has a timeout of 7 - A, and
  must reach the kernel before the late lease ends, at 7 + A at most:
  7 + A + 7 - A. The third stop keeps the stage from seeing that this is late
  too. More stops do not add to it.

A delay of the stage of more than 0.1 s from load counts as a stop here: on
a loaded host, two stops at exact moments can reach 14 s.

A script that makes the same transactions, not playpen's test suite, measured
11.9 s and 13.9 s.

The VMM starts only once the first of these re-reads has granted the lease.
A grant that the kernel refuses is tried again every 0.05 s until 7 s after
that re-read's start; then the run is refused, with the kernel's answer, and
nothing is run.

- A re-read that finds the pass against the run ends it at once, as above.
- One that does not answer within 3 s ends it too, though the pass may still
  be good: `stopped_by_pass` is true and the reason says so.
- One that could not be made (no process, or a child that died) is not a
  verdict: it is tried again every 0.25 s until the lease ends.
- When the lease ends, the supervisor stage kills the VMM, and the run fails.
  `hostile.pass_lapse` says why: `pass-unanswered` (`stopped_by_pass` true),
  `playpen-slow` (playpen was stopped or not run in time; false) or
  `not-checked` (no re-read could be made; false). So a run on a pass does
  not survive Ctrl-Z for more than a few seconds.
- If the supervisor stage alone is stopped and the pass stays good, the
  kernel closes the network as above, but nothing kills the VMM: it runs on
  without a network until the stage continues, and the run then ends as
  `playpen-slow`. A stop of playpen, or a pass found revoked, still kills
  it, 0.5 s after the cut that the stage does not answer. The VMM also runs on
  without a network when playpen itself is stopped within the 2 s of grace
  after it asked for the cut, until playpen continues. If the stage is
  killed, the VMM dies with it, and the run fails.
- When the run ends without a stop while a re-read is under way, the network
  is gone with it, and playpen waits for that re-read, normally for what is
  left of its 3 s. If it finds the pass good, the run's own result stands. If
  it finds the pass against the run, or does not answer, the run fails as
  above, with `the run had already ended, but at its last check` in the
  reason. One that could not be made is tried again as above. So the longest
  wait is until 7 s after the start of the last re-read that found the pass
  good, and up to 2 s more for a re-read that SIGKILL cannot end. A stop
  signal ends it at once, and the run then fails as stopped. The approval's
  end does not: a run that was over in time does not fail for it, nor for the
  pass's expiry, which a re-read begun after the run's end judges at that
  end. `ended_at` is the run's end, before this wait.
- Any of these before the VMM has started refuses the run, with nothing run.

A re-read that SIGKILL cannot end (its filesystem holds it) is left after
2 s, named in `failures`; it holds only its own pipe and the pass's
directory open, and the run's empty scope stays until it ends. After the
stop the teardown's look at the mounts is the only other thing that touches
the pass's filesystem, within its own bound ("Teardown", below). A
filesystem that answers with old content is not noticed.

Without `--pass` the gate has no lease, and none of the above applies. While
playpen runs, a stop signal and the approval's end are acted on also when the
supervisor stage is stopped: 0.5 s after a cut that the stage does not
answer, playpen kills the VMM, again and again until the stage answers or no
VMM is left, and 10 s after the stop it kills the stage. One gap is left:
while playpen waits for pasta to start (10 s at most, and some seconds more to
clear one that failed), it looks at no signal, and the stage may start the VMM
meanwhile, with its network. playpen acts on the signal once pasta has
started or failed.

While playpen itself is stopped, nothing of it acts. Ctrl-Z stops playpen
alone: the stage and the VMM are in a session of their own, and do not get
the terminal's signal. The
guest then runs on and keeps its network until the end second of `--until`,
from which the gate's own time rule refuses its traffic, and without a limit
when there is no `--until`. When playpen continues, it acts on what it
missed. If it is killed, stopped or not, the stage and the VMM die with it.

No IPv6: the guest kernel is built without it,
the TAP has no IPv6 address, and the gate forwards no IPv6, so there is no
neighbour discovery or router advertisement to filter; an IPv6 grant is
withheld.

**Output.** The guest's agent sends the command's stdout and stderr, its
exit status and the declared exports over vsock (`src/guest_channel.rs`).
playpen shows stdout and stderr after the run, not as it runs, and exits
with the exit status the guest claims, only when nothing failed; any
failure, refusal, overflow, timeout, a VMM exit other than 0, a missing
DONE or an unclean teardown makes the exit status 1. `--export
GUEST_PATH` (absolute, at most 4) declares an artifact; it needs
`--artifacts DIR`, a new directory, which then holds `stdout`, `stderr`,
`serial.log` and `exports/INDEX.bin`. The host keeps an export only when
it got exactly the size the guest declared, and reports the guest's claim
apart from the size and SHA-256 it measured (`hostile.channel`). When
the receiver closes the guest's control connection before DONE (an
overflow, a bad frame, a timeout) or the guest ends it, the guest can no
longer report, so playpen ends the VMM at once (its leaf killed) and the
run fails, instead of waiting for the guest's command to end on its own.
So it does when the receiver itself ends while the VMM runs (it failed or
was killed), since nothing then takes the guest's output (bn-3ngg).

**Teardown.** After the VMM exits, playpen checks that the VMM's leaf is
empty, waiting at most 5 s, then kills what is left and waits again. Then the TAP, the receiver's leaf and
the vsock directory are removed. Then it checks from the host, and reports
in `hostile.teardown`: no process runs as the VMM's IDs (the same query
must have found the VMM while it ran), no process holds the run's network
namespace, pasta is gone, the TAP, the vsock directory and both leaves
are gone, no host mount names the run's directories (a mount point in
them, with mountinfo's escapes undone, or a bind of anything in them
mounted anywhere, matched by device and inode), nor does a mount of the
run's own namespace, and the images are
unchanged. A scan that cannot run (`/proc` or the mount table unreadable,
the run's network namespace not learned) is a problem, never a count of
0. Any problem is named in `hostile.teardown.problems`, and the
run fails with "the run was not cleaned up".

A mount that has stopped answering does not hold the teardown up
(bn-ydp6). playpen looks at each mount in a child process it can leave, and
says one of two things of a mount it could not look at:

- **A problem** (`hostile.teardown.problems`): it is a mount of one of the
  run's files or directories, or may be, and playpen could not tell. The run
  fails with "the run was not cleaned up".
- **A notice** (`hostile.teardown.notices`, left out when empty, and
  stderr): it is not a mount of one of them. It does not change the run's
  result or exit status, which other checks may.

First come the mounts of the filesystems that hold the run's files, 3 s
each. When one does not answer, its `stat` fails or another mount covers it,
the path that mountinfo gives within the filesystem (its fourth field)
decides. At or below one of the run's directories (the run's own, and the
output's, in it or at `--artifacts`), the mount names the run, which is a
problem as any such mount is. Anywhere else it is a notice, when each of the
run's files on that filesystem has one link. It is a problem when one has
more, when what the mount shows was deleted, when the place of any of the
run's directories on that filesystem is not known, and always when the
filesystem is not ext4, btrfs, overlay or tmpfs: only on those four was the
field shown to agree with `stat`.

A mount of a directory above one of the run's is a notice too, and says that
the run's files can be seen through it. The check is for mounts made of the
run's own files or directories. One above them does not name them, and there
is always one: the mount of the filesystem they were made on. One that can
be looked at is no match and is not mentioned.

Then come the mounts of other filesystems, 1 s each. None can be a mount of a
file of the run's, so one that does not answer or whose `stat` fails is a
notice.

After 3 mounts that did not answer, or 6 s in all, the rest are not looked
at, and are judged as above, by their filesystem and fourth field. So is one
still waited for at the 6 s, as when playpen was stopped (SIGSTOP) meanwhile:
it is said to have had no time, not to have been slow. The whole takes at
most 6.5 s. The last 0.5 s is for judging, which waits for nothing, and for
the killed children to end; one that does not is left and named. A child left
so ends when the mount that holds it answers or goes. Until then the run's
cgroup scope stays (`playpen-*.scope`, with its `sup` leaf). The child has
only the two root directories it looked from open, which do not keep the
run's mount namespace, nor does it keep the caller's working directory or
hold up later runs. A line of a mount table that cannot be read is a problem.
What is in the run's directories is listed first, in a child too. At most
10000 entries are read, all directories together: each directory and each name
in one counts, a further hard link of the same file too, and what lies in
one directory given and below another counts twice. More than that, a listing
that failed or one that was given up is a problem: the mounts were not
checked, and the run fails. If
the run's own files or the artifacts are on a filesystem that stopped
answering, playpen waits for it until a second stop signal; if the report is,
until it answers.

**Stop signals before and after the run** (bn-3car). playpen holds SIGINT,
SIGTERM, SIGHUP and SIGQUIT from before it creates or empties the `--report`
file until it exits. Before that it has made nothing, and they have their
default action; so they do while it opens a report that is not a regular file
(a FIFO waits there for its reader). One that playpen was started to ignore
(`nohup`) stays ignored before and after the run; during the run all four
stop it ("Network").

- **Before the run** the first one stops it. `outcome` is `not_started`,
  `stop_reason` `playpen got SIGTERM`, the message `stopped: playpen got
  SIGTERM before the guest was started; nothing was run`, the exit status 1,
  and the run's directories are removed. A run that had already been refused
  for another reason, and was only being cleaned up, keeps that reason in the
  message (`it had been refused already: ...`). The images' hashes and the run's
  files, mke2fs included, are made in a child process, which is killed with
  all it started; one that SIGKILL does not end within 0.3 s (a read on a
  filesystem that stopped answering) is left and named in the message.
  Between these steps playpen looks for a signal. What it does itself is
  short as a rule, but the stop waits for it: it opens the images' lock,
  checks Firecracker's hash, takes the VMM's ID and tries `/dev/kvm`; it looks
  for `newuidmap`, `newgidmap`, `mke2fs` and `busctl` on `$PATH` (5 s each at
  most); and it asks the user manager for the scope (20 s at most). These
  waits have no bound of playpen's, and none of the four signals ends them:
  - The cache, on a filesystem that stopped answering.
  - The account database, when it is a service (sssd, LDAP) that does not
    answer. playpen asks it for the user's name and home (bn-28pc).
  - The runs folder that the ID slot of a killed run names, which may be
    under another `$XDG_CACHE_HOME`.
  - `$XDG_RUNTIME_DIR`, or the temporary directory used in its place.
  - The try of `/dev/kvm` in a child, if that child does not end (bn-3s38).
  - While another process holds the images' lock, the read of that process's
    command line in `/proc`, if the kernel holds it up.

  The approval's end and the pass are not looked at in this time: an approval
  that has ended, or a pass that was revoked, by the time the run starts
  refuses it before its VMM starts.
- **After the run**, from when playpen has seen the supervisor stage end, the
  first one changes neither the result, the report nor the exit status, and
  stderr says that the run has ended. One that is read within 0.5 s of the
  last that counted is taken as the same. playpen reads them between the steps
  of the teardown, every 0.05 s while it looks at the mounts, and at once in
  what a child does; a step that waits for a process to go can delay that
  (pasta 2 s, the VMM's cgroup 5 s, the receiver's 10 s, each at most), and
  two that come meanwhile count as one. Two waits have no bound: pasta's own
  files, in the runtime directory, are removed by playpen itself, and that can
  be a temporary directory on a filesystem that stopped answering; and closing
  the run's mount namespace can be the last unmount of a filesystem that the
  host unmounted during the run, which may write to its server. The second
  signal gives up on what is left:
  - The look at the mounts ends. The mounts not looked at are judged as when
    its time is up ("Teardown").
  - The listing of the run's directories for that look, the images' hashes
    after the run, the copy of the command's output into memory, the removal
    of the run's directories and the giving back of the VMM's ID are each done
    in a child. The listing and the hashing are ended at once, with a problem
    that says what was not checked; `images_unchanged` is then false. An ID
    not given back stays out of use until the next run or `playpen cleanup`
    finds it free. The copy, the removal and the ID each get 2 s, from
    that signal or from their own start if it is later (0.5 s when a child was
    left before), and are then ended; for the removal, a problem names the
    directories. A copy that failed, or has not the number of bytes that the
    receiver kept, fails the run with "the command's output is not whole, or
    could not be read" in `message` and `hostile.failures`; so does one that is
    no regular file any more. Only the length is compared: if something that can
    write to `--artifacts` replaces a stream's file by one of the same length
    before the copy, playpen shows that and does not notice (bn-5p5n). No file of the run's is open in playpen when the
    removal begins. The report is written, keeps
    `hostile.exit_claimed`, and says in `message` that playpen gave up; the
    exit status is 1.
  - The report is written and then the output shown by playpen itself, after
    the removal. There the second signal ends playpen at once with exit status
    1, from a signal handler, which first writes one line to stderr, if that
    takes it without waiting: what may be cut off, and which directories stay.
    A signal answered before this counts as the first. Once the report is
    written, only the output can be cut off, as when nobody reads it; the
    report then has the run's own `playpen_exit_status`, not this 1. An error
    in showing the output changes neither the report nor the exit status.
  - A report to a pipe or a terminal (`--report /dev/stdout`), or to the
    regular file that playpen's stdout or stderr is open on (the same with
    `>FILE`), is written after the output instead, as both may go to the same
    place, and there the second signal can lose it. In such a regular file the
    report is written from its start, over the output; what is left of a longer
    output follows it, and the file is then not valid JSON.
- **In between** is a short stretch, about 10 ms where measured: the guest's
  results are written, but playpen has not seen the stage end. A signal then
  still counts as a stop during the run, so the run fails, but
  `hostile.exit_claimed` has the command's own status if the stage had got
  it. With `--pass` the stretch lasts until the last check of the pass is over
  ("Network").

While these signals are held, playpen's own lines on stderr wait for its
reader. With a full pipe that nobody reads, or a terminal stopped by Ctrl-S,
none of the four ends playpen then, except by the handler above; SIGKILL does.
That handler looks whether stderr takes its line first. If another process
fills the pipe in that moment, its line for a first signal waits for the
reader, and its line for a second one is ended after 1 s by SIGALRM, so that
the exit status is 142 to a shell, not 1.

The report is written straight into the file that was emptied at the start,
not to a temporary file. One that was cut off is empty, or a JSON object
without its end, which does not parse; if only the last newline is missing,
it parses and is complete.

If the `--report` file is on a filesystem that stopped answering, playpen
cannot end until it answers: neither a second signal nor SIGKILL ends a
process that waits in such a write. The run is over by then, its VMM gone and
its directories dealt with. Opening the file at the start can wait in the same
way, before anything was run. A stdout or stderr that is open on a file of such
a filesystem holds playpen up too: the handler above does not run in such a
wait, so a second signal does not end it, though SIGKILL ends some.

**Report.** The host's measurements and the guest's claims are kept
apart (bn-1sn2). Host sensors see the VMM, the receiver, the forward gate
and the teardown, not the guest's processes, and what the guest says is
untrusted. `hostile` holds `profile` (`"hostile-preview"`), `label`
(`"experimental"`), `observation` (`"outer boundary"`: every measurement in
the record is the host's), `not_assessed` (`["guest_process_attribution",
"ipv6", "inbound"]`), `kvm` (the `/dev/kvm` mode and why),
`vmm_host_ids`, `vmm_jail_checked`, `firecracker`, `images` (name, path, pin, and the SHA-256
before and after: the kernel, the root image, Firecracker, the input and
request images), `channel` (the receiver's counts, the guest's claims in
`guest`, the streams, exports and serial log's counters as the host
measured them), `exports`, `exit_claimed` (the guest's claim; the host
cannot see the command end), `failures`, `vmm_exit`, `cut_at`,
`cut_packets`, `late_packets` (with an end), `lapsed_packets` (with a
pass; these three are what `refused_after_end` sums), `pass_lapse` (when the
lease ended the run), `grant_packets` (per grant,
in the order of `allowed`; null for a withheld IPv6 grant), `teardown`
and `timings`. Each entry of `exports` is one export connection, in
arrival order, then each declared export that had none: `index`,
`declared` (the `--export` path), `claimed` (the size and SHA-256 the
guest's header gave), `measured` (the size the host received and the
SHA-256 it computed of those bytes) and `result`: `match`, `mismatch`
(kept, but the measurement is not the claim), `refused` or
`not_received`. Anything but `match` fails the run, and `failures` names
both values of a mismatch. The timings:
- `scope_to_exec_s`: from the run's scope to the VMM's start (when the
  jail has started it);
- `cold_start_s`: from the VMM's start to the guest init's `playpen-init:
  up` on the serial console, by the console's host-side stamps;
- `readiness_s`: from the VMM's start to the host's receipt of the
  agent's READY;
- `exit_to_cleanup_s`: from the VMM's exit to the checked teardown.

The top-level `dropped`, `stop_reason`, `stopped_by_until` and
`stopped_by_pass` mean what they do for the other profiles.

**Not taken yet**, each refused by name: `--host`, `--pass-hosts`,
`--pass-dir-writable`, `--pass-broker`, `--no-network`, `--on-drop`,
`--fixture`, `--hide`, `--expose`, `--display`, `--without-landlock`,
`--new-session`, `--private-tty`, `--events-fd`, `--require-enforced`,
`--expect-plan`, `--fail-on-drop`, `--live-drops`, `--report-grant-use`,
`--report-contacts`, `--capture`, `--lo-addr`, `--ro`,
`--workspace-overlay`, `--write-max`, `--memory-max`, `--tasks-max`,
`--without-limits` and `--identity caller`. `playpen plan` refuses the
profile. A killed playpen (SIGKILL) can leave its run directory under
`$XDG_CACHE_HOME/playpen/hostile/`, pasta's PID directory and its vsock
directory, which the subordinate ID owns; `playpen cleanup` does not remove
these yet.

### Previewing a run

`playpen plan --no-network -- printf hello` describes the command and its
effective settings. Use `--format json` for the versioned `plan` object.
For example, its `network` field is `"none"` for this invocation, and its
`dns_stub` field, `"127.0.0.1:53"`, is where the DNS stub listens ("Name
lookups", 4.1). Preview
uses the same validation as run, reads the current pass and resolves socket
exposures. It leaves the report path untouched. With `--capture FILE` the
plan has a `capture` field, the path as given; plan neither creates nor
checks the file. Without `--capture` the plan has no such field, so
digests of earlier plans stay valid. Availability of helpers,
namespace setup and installation of the filter are determined at launch.
Command arguments and paths use JSON strings for UTF-8 and an object with a
`unix_bytes` array for other byte sequences. Grant order is canonical; host
mapping and argument order are preserved. With `--pass-hosts` the plan has
`"pass_hosts": true`, and `hosts` lists the entries from the pass after the
`--host` ones. Without it the field is absent, so plans without the option
keep their digest. The same holds for `--live-drops` and `"live_drops":
true`, for `--report-contacts` and `"report_contacts": true`, for
`--on-drop` and `"on_drop": "cut"` or `"stop"`, for
`--pass-dir-writable` and `"pass_dir_writable": true`, and for
`--pass-broker` and `"pass_broker": {"protocol", "hallpass_revision",
"state_directory"}`. `plan` checks the
pass's directory as `run` does (4.1, "The pass inside the sandbox") and
refuses the same layouts.

The top-level `digest` is SHA-256 of the compact JSON encoding of the
plan (object keys in lexical order). Give it to `run --expect-plan DIGEST`
to require the same effective settings, working directory, argument bytes,
and original pass bytes. Playpen compares at validation and again before it
releases the workload. Normal expiry and revocation checks apply throughout.
If the digest differs, the refusal says so and prints the current plan's
fields on one line, each value cut at 160 characters. The digest is all that
was reviewed, so playpen cannot say which field differs; compare that line,
or `playpen plan --format json`, with the reviewed plan. The digest describes configuration.

The digest binds exactly the keys of the plan object. Always present:
`schema`, `fixture`, `fail_on_drop`, `instrumented_grants` (with
`--report-grant-use`), `require_enforced`, `command`, `cwd`, `pass`
(file, id, digest, labels, recheck interval, name limits, coverage),
`allowed`, `hosts`, `until`, `network`, `dns_stub`, `loopback_addresses`,
`hide`, `expose`, `display`, `display_paths`, `socket_guard` and
`new_session`. Present only when given, so that older digests stay valid:
`private_tty`, `pass_hosts`, `capture`, `live_drops`, `report_contacts`,
`on_drop` and `pass_dir_writable`.

Under `--profile native` the plan is `playpen.plan.v2`: the same keys,
`schema` set to `"playpen.plan.v2"`, and one more key, `native`, always
present in v2. A default-profile plan has no `native` key and stays
`playpen.plan.v1`, so its bytes and digest are what they were. A v1 digest
never matches a native run, and a v2 digest never matches a default-profile
run. `native` is computed from the same checked inputs the launch uses:

- `profile`: `"native"`;
- `identity`: `"subordinate"` or `"caller"` (`--identity`);
- `ro`: the `--ro` paths, canonical, sorted by their bytes, without
  repeats. The order of `--ro` does not change what the command sees;
- `readable_copies`: the files in those grants that the command's ID could
  not read and that playpen shows as readable copies, sorted the same way
  (empty with `--identity caller`);
- `workspace`: null, or `{"kind", "path", "write_max"}`: `"copy"` or
  `"overlay"`, the canonical directory, and the bound of its changes as
  `{"bytes", "inodes"}`;
- `limits`: null with `--without-limits`, else `{"memory_max",
  "tasks_max"}` in bytes and tasks, defaults included;
- `env`: one `{"name", "source"}` for each `--env` name, sorted by its
  bytes, from the last `--env` for that name, as at launch: `source` is
  `"caller"` for `--env NAME` and `"given"` for `--env NAME=VALUE`;
- `test_open_dir`: `true` with `PLAYPEN_TEST_OPEN_DIR=on`, a hook for
  playpen's own tests that adds a world-writable `/open` outside every
  Landlock rule to the private root; absent without it, so older digests
  stay valid. A plan made without the hook does not match a run with it,
  and the other way round.

The last `--env` for a name decides, under both profiles, and the earlier
ones for that name have no effect. A last `--env NAME` that the caller does
not have leaves `NAME` as it would be with no `--env NAME` at all: under
`--profile native`, `HOME`, `PATH`, `USER` and `LOGNAME` keep playpen's
values and any other name is unset; under the default profile the variable
is as inherited. So `--env TOKEN=x --env TOKEN` from a caller without
`TOKEN` gives the command no `TOKEN`, as `--env TOKEN` does, and both have
one digest.

Paths and names use the same encoding as the rest of the plan. The native
preview's `at_launch` repeats what `native` does not bind:

- the values of `--env`. A value given on the command line is not printed
  by `plan` or by a refusal, and a hash of it would let anyone who reads
  the plan test guesses of a short secret. A changed value keeps the
  digest; a changed name or source changes it;
- the subordinate ID: each run takes a free slot of the caller's range at
  launch (`--identity subordinate` is bound, the number is not);
- the device and inode numbers of the grants and the workspace, which a
  remount can change, and what the granted paths and the workspace hold;
- the system call filter and the Landlock rules, which follow from the
  playpen release and the fields above.

The variables the command keeps under `--profile native` without
`--env` (`HOME`, `PATH`, `TERM`, `LANG`, `LANGUAGE`, `LC_*`, `USER` and
`LOGNAME`, `playpen help run`) are fixed by the release; their values are
not bound either.

The digest does not bind: the environment the command inherits (`PATH`,
`LD_PRELOAD`, `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, `NO_PROXY` and
every other variable); the program the first argument names, which is not
resolved to a path and whose contents, like those of every file the command
reads, are not hashed; `--report` and `--shareable-report`; `--format`;
`--expect-plan`; helper availability, namespace setup and the firewall,
which are checked at launch; and later pass edits. Program and filesystem
contents, the environment and pass edits have their own lifetimes.

The resolved executable path and the proxy variables are not bound, by
decision. Egress is limited by the grants, which the digest binds: a proxy
variable can only direct the command to an address a grant already allows,
and another program meets the same grants. A path is not the program's
contents, so binding it would suggest more than it checks. A binding would
also need a new option, because a key that is always present changes every
existing digest.

### Resolving names for `--allow` and `--host`

```text
playpen resolve NAME... [--port PORT] [--ipv4] [--format text|pretty|json]
```

Run outside the sandbox. For each `NAME` (a host name as `--host` takes
it, lower-cased) it calls the system resolver (`getaddrinfo`, through the
standard library) and prints the options that approve the addresses it
returned. It sends nothing to them, starts no helper, reads no pass and
writes no file. `--port` (default 443, 1 to 65535) is the TCP port of the
`--allow` lines; `--ipv4` leaves out IPv6 addresses.

Text and pretty output print on stdout, one per line, first `--allow
ADDR:PORT/tcp` (IPv6 as `[ADDR]:PORT/tcp`) for each distinct address,
sorted with IPv4 first, then `--host NAME=ADDR` for each name in the order
given and each of its addresses, sorted. Each printed option is parsed by
the parser of `run` first; an address that is refused (loopback, link-local
IPv6, unspecified) is left out and named on stderr. So
`playpen run $(playpen resolve NAME...) -- COMMAND` works; an IPv6 line
contains `[` and `]`, so run `set -f` before such a substitution. stderr
carries the notes, a line for each name that gave no address that can be
approved, and `playpen: caution: these are the addresses the names have
now, from this host's resolver. They change, and the resolver is trusted:
check that they belong to the service before you approve them.`

JSON: `{"allow": [SPEC...], "hosts": ["NAME=ADDR"...], "unresolved":
[NAME...], "advice": [...]}`. The first advice has type `changes` and the
caution; each note is an advice of type `lookup`.

Exit 0 means every name gave an approvable address. Exit 1 means at least
one name gave none (the others are still printed). Exit 2 means an invalid
name or port, with nothing on stdout.

### 4.3 `playpen rules`

```text
playpen rules [--allow SPEC]... [--until RFC3339] [--report-contacts]
              [--on-drop cut|stop] [--format text|pretty|json]
playpen rules --pass FILE [--only LABEL]... [--pass-hosts] [--until RFC3339]
              [--report-contacts] [--on-drop cut|stop]
              [--format text|pretty|json]
```

Prints the ruleset that `run` would load for these rules. Sends nothing,
creates nothing. Text: the ruleset. JSON: `{"allowed": [SPEC...], "pass":
{...} or null, "until": TIME or null, "ruleset": "..."}` with canonical
specs; `pass` has the same fields as in the report (4.5); `notes` lists
the NOTE texts below (empty when there are none). A bad spec is
refused (exit 2, nothing printed on stdout). An empty `--allow` list is
allowed here and prints the ruleset that allows nothing. With `--pass`, the
pass is loaded and checked exactly as by `run` (window included: an
expired, not-yet-valid or revoked pass is refused), and `--allow` beside
it, `--only` without it, and an unknown label are refused. `--pass-hosts`
is accepted as by `run` and changes nothing in the output: host names add
no rule. `--until` is checked as by `run` (a time in the past, or with
`--pass` later than `valid_until`, is refused) and adds the time rule
(section 6.1); with `--pass` and no `--until` the time rule is at
`valid_until`. `--report-contacts` prints the ruleset that `run
--report-contacts` loads: each grant rule ends in `goto contacted` in
place of `accept`, and the `contacted` counter, the `seen4`, `seen6`, `answered4`, `answered6`,
`reset4` and `reset6` sets, the `contacted` chain and four rules in the
input chain are added (sections 6.1, item 7, and 6.2). Without it
the output is the same as before the option existed. `--on-drop cut` or
`stop` prints the ruleset with the tripwire (section 6.1; both values give
the same ruleset), and the JSON then has `"on_drop": "cut"` or `"stop"`;
without it there is no such key. The two options change separate parts
of the ruleset and can be combined.

### 4.4 `playpen doctor`

```text
playpen doctor [--mode offline|egress] [--format text|pretty|json]
```

`--mode egress` is the default and retains the full egress check. `--mode
offline` does not require `pasta`; it demonstrates a real `--no-network`
command and verifies (`offline loopback only`) that the sandbox has only
`lo` and `discard0`, that both default routes lead to `discard0`, and that
a TCP attempt to `192.0.2.1` port 9 and a UDP attempt to `2001:db8::1`
port 9 are refused and counted. Both modes require user
namespaces, a working `nft`, and Landlock ABI 9 or later, and run local
privilege, Unix-socket, rename and VM-socket checks. Egress mode additionally requires `pasta`
and tests approved TCP, UDP, and IPv6 destinations against blocked ones.

For example:

```text
playpen doctor --mode offline --format json
playpen doctor --mode egress --format json
```

JSON retains the existing top-level `ok` and `checks` fields, and adds
`mode`, `capability`, and `probes`. The capability status is `available` when
every requested probe passed, `unavailable` when a prerequisite prevented
the mode from being demonstrated, and `failed` when an executed probe failed.
Probe entries say `executed` or `untested`; untested entries include the
preflight reason. For example, an absent pasta makes egress `unavailable` and
its egress probes `untested`, while offline can still be tested successfully.

The egress checks, without changing any host setting, except that, like
every run, they load the `vsock` module where it is not loaded (section 5,
step 3):

1. user namespace settings (section 3). The AppArmor restriction setting is
   informational: a per-binary profile may permit playpen, so live namespace
   probes determine whether the process can actually use namespaces;
2. `nft --version` and `pasta --version` run;
3. Landlock ABI 9 or later (`FAIL` otherwise, with the same message `run`
   gives);
4. whether the kernel allows `TIOCSTI` (always `ok`; says whether the
   default command will run in its own session);
5. a self-test of the real mechanism, run only if 1 to 4 pass: playpen
   runs itself in a sandbox with pasta, with documentation addresses
   (`192.0.2.1`, `192.0.2.2`, `2001:db8::1`, `2001:db8::2`) added to the
   sandbox's own `lo`, approves some ports on the first of each, and checks
   that approved TCP, UDP and IPv6 destinations are reached and the others
   are not;
6. `default routes`: a sandbox with pasta must have a default route for
   IPv4 and for IPv6. The detail says, for each family, whether the route
   is this host's (copied by pasta) or one playpen added because this host
   has none (section 5, step 8);
7. a second sandbox in which the command tries `nft flush ruleset`, `nft
   add table`, netlink address, link, link-state and route changes (adding
   an IPv4 default route, deleting the IPv6 one), raw IPv4, raw IPv6 and
   packet sockets, joining the user namespace of PID 1, and reading PID
   1's memory; none may succeed, and the command must have no
   capabilities;
8. a third sandbox (`--no-network`) that must reach its own private Unix
   socket and must fail to connect to the host pathname and abstract sockets
   doctor creates. Doctor requires one structured result for each endpoint;
9. `renames and links across directories`: a sandbox (`--no-network`)
   runs `probe reparent`, which renames a file, hard-links a file and
   renames a directory from one directory into another in a fresh
   directory below its temporary directory. `ok` when all three work.
   Under the default guard Landlock refuses them with `EXDEV` unless the
   ruleset grants `REFER` (section 7);
10. `VM sockets (AF_VSOCK)`: doctor listens on a VM socket (any port, in
   the caller's network namespace), and a fourth sandbox (with pasta; under
   `--mode offline`, `--no-network`) runs `probe vsock --try PORT`, which
   reads the sandbox's `/proc/sys/net/vsock/ns_mode` and connects to CID 1
   (the loopback transport) at that port. `ok` when the command reads
   `local` and does not connect, or when the command cannot create an
   AF_VSOCK socket at all. `FAIL` when it connects, when the run is
   refused because the sandbox is not `local` (the detail is the
   refusal), and on a kernel with VM sockets and no VSOCK namespace mode
   (before Linux 7.0; runs go ahead there, and the start line says that VM
   sockets are not confined). Such a kernel also lacks Landlock ABI 9
   (Linux 7.1), so there the check is normally `untested`.

Pretty output labels each check `ok` or `FAIL`. Text output places the check name first. Unrun checks are marked
`untested`. Doctor also warns, without changing its status, when the
test-only AppArmor profile `playpen-qualify` (section 4.4.1) is loaded:
pretty `WARN AppArmor test profile: ...`, text `AppArmor test profile
warning ...`, and an entry `{"name", "detail"}` in the JSON array
`warnings` (empty otherwise). The detail names the command that unloads
it. Doctor learns this from `/sys/kernel/security/apparmor/profiles`, or,
where only root may read that list or it is missing (unless
`/sys/module/apparmor/parameters/enabled` says `N`), by asking for the profile on the exec
of `playpen version` as qualify does (granted: loaded; `ENOENT`, no such
profile or no `/proc/self/attr/apparmor`, and `EINVAL`, AppArmor not
active for the process: not loaded). When it cannot tell (the list unreadable and the request refused
otherwise, for example after the profile `playpen` was unloaded) and
`kernel.apparmor_restrict_unprivileged_userns` is 1, the warning says it
cannot tell and names the root check (`sudo grep '^playpen-qualify ('
/sys/kernel/security/apparmor/profiles`) and the unload command. Without
AppArmor's list of loaded profiles, or with the restriction off, an
unknown state is no warning. Exit status 0 when the selected mode is demonstrated, 1
otherwise. Existing JSON check objects retain `name`, `ok`, and `detail`.

### 4.4.1 `playpen qualify`

```text
playpen qualify --list [--format text|pretty|json]
playpen qualify [--source TRUSTED_PATH] [--require SCENARIO]... [--format text|pretty|json]
playpen qualify --profile native --list [--format text|pretty|json]
playpen qualify --profile native [--source TRUSTED_PATH] [--bones PATH] [--format text|pretty|json]
playpen qualify --profile hostile-preview --list [--format text|pretty|json]
playpen qualify --profile hostile-preview [--source TRUSTED_PATH] [--format text|pretty|json]
```

`--list` prints the scenario catalog and prerequisites without executing checks.
The default invocation runs the named native scenarios and records results. The
scenario set covers offline command isolation and loopback, local privilege
and Unix-socket guards, egress filtering, run-loopback behavior, hallpass
egress, the private runtime-directory fixture, the gateway mapping test on its
dummy-interface fixture, routed peer redirect and UDP controls, and ordinary
PTY input. The terminal scenario checks interactive input.

Direct doctor probes exercise the installed `playpen` executable and are
labelled `installed_binary`. Cargo integration tests require an
explicit trusted `--source` directory containing this package's `Cargo.toml`
and `Cargo.lock`; they are labelled `source_tree` and run with `cargo test
--locked --offline --manifest-path ...`. Without `--source`, those scenarios
are `unsupported` and Cargo is not started. This prevents qualification from
silently testing a different checkout than the operator selected.

The result for each scenario is `executed`, `unsupported`, or `failed`.
Cargo scenarios invoke one named test with `cargo test --locked
--offline`; a test's `SKIPPED:` reason becomes `unsupported`. A failed
assertion remains `failed`. Repeat `--require` for scenarios a qualification
job needs. The command fails if any scenario failed, or if any required
scenario is unsupported. Optional unsupported scenarios remain visible
without blocking the job.

For example, `playpen qualify --source "$PWD" --require offline-command
--require unix-socket-guard --format json` requires those two native checks.
If `PLAYPEN_PASTA` names a missing executable, `playpen qualify --source
"$PWD" --require egress-filter --format json` reports that scenario as
unsupported and exits 1; offline scenarios may still execute.

The scenario IDs are `offline-command`, `offline-loopback`,
`network-privileges`, `unix-socket-guard`, `cross-directory-rename`,
`socket-runtime-directory`,
`egress-filter`, `run-loopback`, `pass-egress`, `gateway-host-loopback`,
`routed-peer`, `terminal-pty-input`, `crash-core-store`,
`private-tty-signals`, and `native-syscall-filter`.

The `native-syscall-filter` scenario is a doctor probe: in offline mode,
where the native profile's conditions hold, `playpen doctor` runs
`playpen probe syscalls` under `--profile native` and checks that each
call and socket family gets the filter's answer. Where the conditions do
not hold, or the architecture has no filter, it is `untested`, which does
not fail the offline mode.

The `crash-core-store` scenario crashes a copy of `sleep` outside playpen,
which must leave an entry in the host's core store (the control), and the
same inside, which must not. It needs a `core_pattern` that pipes to
systemd-coredump; elsewhere it is `unsupported`.

The `routed-peer` scenario runs `tests/routed_peer.py` from the trusted source
against the qualifying executable. It needs Python 3, ip, unshare, curl,
dummy-interface support and the egress prerequisites. HTTP and UDP listeners
record actual deliveries in an isolated namespace. The fixture compares these
observations with the command outcome and firewall counters for each run.

#### Profile qualification

`--profile native` runs the rows that a release of the native profile
requires (docs/sandbox-plan.md §19.2) instead of the scenarios. It does not
take `--require`: every row is required. The rows are:

| Row | Cases |
| --- | --- |
| `ADM-01` | five refusals of a missing or disabled requirement, each with a control that runs |
| `ADM-02` | the command's first action records every layer armed, over 30 or more launches with four verified holds at each externally visible release point, and a refused launch leaves no record |
| `OBJ-01` | hidden paths, links, the built root, Landlock rules, a caller-only file |
| `OBJ-02` | a hard link to a host file in a copied tree and in a grant, a symbolic link in a grant, a bind alias below a grant and in a copied tree |
| `OBJ-03-inherited-descriptors` | descriptors the launcher inherits (a host file, directories, a pipe, a Unix socket, a memfd, an eventfd) do not reach the command, in a plain run, in a workspace copy and on a terminal (where its standard streams are its private terminal); its standard streams carry bytes |
| `NET-03-filter` | the system call filter |
| `NET-03-host-unix-sockets` | host pathname sockets, in a `--ro` grant and outside every grant, and abstract sockets, of the host's network namespace and of the sandbox's outside the command's Landlock domain; the command's own sockets work |
| `LIFE-01` | the run ends with its launcher, a daemon included; the copy is removed after lingering processes |
| `LIFE-02-memory-tasks` | the memory and task ceilings, and their group |
| `WORKLOAD-bones-offline` | the three cases of `tests/acceptance.rs` on the Bones checkout `--bones` names: its tests under native end as on an unconfined control, a write outside fails and inside succeeds, killing the launcher leaves no process and no group |

Each case is a named test in `tests/native.rs`, or for the workload row
`tests/acceptance.rs`, of the trusted `--source` checkout's HEAD. The tests never run from the working tree. The caller's
toolchain is trusted: `cargo` and `rustc` on PATH, and `CARGO_HOME`
(default `~/.cargo`) with its config. Nothing in SOURCE outside the
commit C is trusted, and that includes SOURCE's `.git`: its config,
refs, replacement refs, grafts, hooks and attributes. Every git call runs
with `GIT_NO_REPLACE_OBJECTS=1`, `GIT_CONFIG_NOSYSTEM=1`,
`GIT_ATTR_NOSYSTEM=1`, `core.fsmonitor=false`,
`core.hooksPath=/dev/null`, `core.untrackedCache=false`,
`core.attributesFile=/dev/null` and `core.autocrlf=false`, and without
the caller's `GIT_DIR`-style variables; the caller's global git config is
trusted. At the start qualify resolves HEAD once (`git rev-parse --verify
HEAD^{commit}`) to a full commit SHA C, and every later git call names C,
never `HEAD`, so a commit or checkout during the run cannot change what
is reported. It refuses a shallow SOURCE and one with `info/grafts`
(`external-input`). It then makes a fresh repository in a mode 0700
`git-XXXXXX` under `$XDG_CACHE_HOME/playpen/qualify/` (default
`~/.cache`), in SOURCE's object format, that reads SOURCE's objects
through an alternate and nothing else of SOURCE's `.git`. It checks there
that C's commit object hashes to C and takes C's tree from it; the
report's `export_tree` is that tree. Every later read of C runs in that
repository, and `git status` for the working-tree fields runs there too,
from a copy of SOURCE's index, so no command named in SOURCE's config
runs. qualify exports C as the raw bytes of its blobs, never through
`git archive`, `tar` or anything that applies attributes, so no
`text`, `eol`, `working-tree-encoding`, `ident`, `export-subst` or filter
attribute in C can change what cargo compiles. It lists C's tree (`git
ls-tree -r -z --full-tree C`) and refuses a tree with a symlink (mode
120000) or a submodule (mode 160000), since either can lead outside the
revision, or with a path that is absolute or has an empty, `.`, `..` or
`.git` component. It checks that the listing is C's tree: built into an
empty index from the listing alone (`git update-index -z --index-info`)
it must write C's tree ID (`git write-tree`). It then streams the blob
IDs through `git cat-file --batch` and writes each file into a new mode
0700 directory `src-XXXXXX` in the same cache directory, outside the
source, so no file of the source is an ancestor of where cargo runs:
mode 0755 for 100755 and 0644 otherwise. After writing, it walks the
export and checks that it holds only regular files and directories,
exactly C's files, each with its mode's permission bits and, hashed with
no filters (`git hash-object --no-filters --stdin-paths`), its blob ID.
Any difference is `export-mismatch`, naming the paths. It also
checks that `cargo metadata --offline --locked` finds no path dependency
outside the export. Before cargo starts, qualify also refuses
a `.cargo/config` or `.cargo/config.toml` in the export (one tracked in
C) or in any directory above it up to `/`, except in `CARGO_HOME`, since
such a file could set a `runner` that forges passing output. A refusal makes every case `unsupported`
with advice of type `external-input`, `export-mismatch`,
`export-failed` or `missing-prerequisite` (no `cargo` on PATH: the detail
reads `missing prerequisite: cargo is not on PATH`), and cargo test does
not start. The export and the fresh
repository are removed when qualify ends; a qualify killed with SIGKILL
leaves them in the cache. The
tests of a suite run in the export, in one `cargo test --locked --offline
--manifest-path EXPORT/Cargo.toml --test SUITE -- --exact --show-output
--test-threads=4 NAME...`, with `PLAYPEN_BIN` set to the executable under
test and `CARGO_TARGET_DIR` set to `build/` in the same cache directory.
That directory is a build cache reused between runs, not an input; the
first run builds from cold. qualify starts cargo (for `metadata` and for
`test`) without every `CARGO_*` variable but `CARGO_HOME`, and without
`RUSTFLAGS`, `RUSTDOCFLAGS`, `RUSTC`, `RUSTC_WRAPPER`,
`RUSTC_WORKSPACE_WRAPPER`, `RUSTDOC` and `RUSTUP_TOOLCHAIN`, so the
caller's environment cannot set a runner, wrapper or flags; PATH, HOME
and the rest are kept. Four at a time keeps a
run within the 64 subordinate-ID slots when other native runs share the
host. The executable under test is the installed file this playpen runs
from, at its canonical path, which must be named `playpen`. The tests run
it at that path, so a host grant for the path (the AppArmor profile
`playpen` of an Ubuntu install) applies to them. Where
`kernel.apparmor_restrict_unprivileged_userns` is 1 and qualify itself
runs under the profile `playpen` alone, that profile would stack
`playpen//command`, which refuses user namespaces, on `cargo test` and
everything it starts, the tests' own playpen included. There qualify asks
AppArmor to start `cargo test` under the test-only profile
`playpen-qualify` instead (`packaging/apparmor/playpen-qualify`, which
`packaging/apparmor/qualify-with-test-profile.sh` loads only while
qualify runs and unloads after; DESIGN.md, section "AppArmor"), when the kernel's list of loaded profiles
(`/sys/kernel/security/apparmor/profiles`) shows it, or cannot be read.
When the list does not show it, no case starts: each is `unsupported`
with "missing prerequisite: the AppArmor test profile playpen-qualify is
not loaded", and advice of type `missing-prerequisite` says the same.
At the start qualify sets inotify
watches on the file (`IN_ATTRIB`, `IN_MODIFY`, `IN_CLOSE_WRITE`,
`IN_DELETE_SELF`, `IN_MOVE_SELF`) and on each directory above it up to `/`
(`IN_CREATE`, `IN_DELETE`, `IN_MOVED_FROM`, `IN_MOVED_TO`, `IN_ATTRIB`; an
event counts only for the name of the path in that directory). Then it
opens the path and records its device, inode, size, modification time and
SHA-256; the device and inode must be those of `/proc/self/exe`, the
running image, and no event may have arrived. Before each suite, after
it, and at the end, qualify reads the events, checks the path again and
hashes it again. A matching event, a lost watch, a full event queue or a
changed file is drift. Drift before a suite fails that suite's cases
without starting it; drift during or after a suite fails the selection
check, so every pass is `unverified`; both give advice of type
`executable-drift` naming the event or change. A file swapped in and put
back while a case runs is caught by the watch. If the watches cannot be
set (an inotify limit), the selection check fails with advice of type
`executable-unwatched`. The test
`native_tests_run_the_selected_playpen` runs with every profile: it reads
the path of `/proc/PID/exe` of a launcher it started and the device and
inode of the file that link leads to, replaced or removed ones included,
and prints both. qualify checks that both are those of the executable
under test, so another file swapped in at the same path, even one put back
before the check after the last suite, fails it. Until it passes, every
other case that passed is `unverified`. An `unverified` case keeps what it
recorded: its detail starts with the reason and the case's own output
follows, so the workload's `recorded` lines stay in the report.

The workload row (bn-2hn2) builds and tests a real project, Bones, twice:
unconfined on one copy (the control), then under native on an identical
copy. Bones is an input from outside the source, given by `--bones PATH`
and passed to the tests as `PLAYPEN_ACCEPTANCE_BONES`; it must be at the
commit qualify names, `86de2f863a238399b96d3c1392a4705bd433e3aa`, passed as
`PLAYPEN_ACCEPTANCE_BONES_REVISION`. Without `--bones` the row's cases are
`unsupported` with advice of type `missing-prerequisite` naming the flag,
and they do not start. Its cases are ignored by default. Each runs in a
`cargo test ... --test acceptance -- --exact --show-output --ignored
--test-threads=1 NAME` of its own, one after another, so one case's
failure does not fail the others, with
`PLAYPEN_ACCEPTANCE_BIN` and `PLAYPEN_BIN` set to the executable under
test. A case that cannot start prints `missing prerequisite:` and what is
missing (the checkout, its commit, a grant such as the ONNX Runtime
download cache); that case is `unsupported`, with the line as
`missing-prerequisite` advice. A failed case's detail starts with the side
that failed (the case quotes the nested cargo output behind `  | `, so
its harness lines are not read as the case's own): `control failed` (the unconfined run; the confined run was
not started), `confined run failed` or `unexplained difference` (a test
binary one side ran and the other did not, or whose counts differ). Each
case prints the `playpen that ran:` and `playpen inode that ran:` lines of
the launcher it started; a passed case whose lines are not those of the
executable under test is `unverified`. The row's `workload` in JSON has
`bones` (the path given), `required_revision` and `recorded`: what the
cases printed of the copy they ran (the commit, its tree, how many files,
a SHA-256 over the copy's files, and each path where the checkout's
working tree differs from the commit, which the copy did not use). The
copy is that commit, never the working tree: the cases write it from the
commit's raw blobs, read in a fresh repository that shares only the
checkout's objects, at safe relative paths, with regular files (modes
100644 and 100755) and links (120000) only. A link's target must be
non-empty UTF-8, a relative path with no empty, `.`, `..` or `.git`
component, that names from the link's own directory a regular file of
the same commit (not a directory, a missing path or another link); it is
written with exactly the blob's bytes. Any other entry is refused, naming
it. The cases check every regular file with `git hash-object
--no-filters`, every link's `readlink` against its blob, and that each
link leads to a regular file of the copy; the copy holds no other link
or special file. The control and the confined run each get a copy of it.
The cargo registry, the toolchains and the ONNX Runtime download cache
are host inputs, granted read-only and reported.

Each case is `passed` (its `test NAME ... ok` line, no `SKIPPED:` line
in its captured output, the harness's final `test result: ok.` line and
cargo's exit 0; a case reported ok in a run where cargo then exited
nonzero or was killed is `failed`, "cargo exited N after reporting ok" or
the signal's name), `failed`, `skipped` (it printed `SKIPPED:`; a
`SKIPPED:` line outside every test's output makes each case of that run
`skipped`), `ignored`, `not_run` (cargo test did not report it, for example
when it ran 0 tests), `unverified` or `unsupported` (not started: no
`--source`, the export was refused, one of the suite's inputs is not in
HEAD's tree, or no cargo). The inputs of a suite are `tests/SUITE.rs`,
`tests/common/mod.rs`, `Cargo.toml`, `Cargo.lock` and `build.rs` when
HEAD has one; when one is missing from the export the suite's cases are
`unsupported` with "tests/native.rs is not in the tree of HEAD (REV)" and
cargo does not start. A row is
`passed` only when it has cases and every case passed. Otherwise it is
`failed` (a case failed), `unsupported`, `incomplete`, or
`not_implemented` (no cases yet). The profile passes, and the command exits
0, only when the selection check and every row passed. While a required row
is `not_implemented` the profile does not pass.

JSON output has `ok`, `profile`, `executable` (canonical `path`,
`sha256`, `dev_ino` as `DEV:INO`, and `version`), `driver` (`source`,
`revision` (C), `tested` ("export of HEAD"), `export_tree` (`git
rev-parse C^{tree}`), `export_dir` (null when no export was made),
`build_cache`, `toolchain_config` (the `path` and `sha256` of each of
`CARGO_HOME/config` and `config.toml` that exists, for information),
`modified`, `dirty_paths`,
`dirty_count`, `test_threads`, `environment` (every `PLAYPEN_*` variable
of the caller's, which the tests inherit, name and value) and
`apparmor`: `restricts_userns` (the
setting above, null when absent), `label` (qualify's own AppArmor
profile, null when unreadable), `test_profile` ("playpen-qualify") and
`test_profile_state`: "not needed", "loaded", "not loaded" or
"unknown: ..."), `selection_check`, `rows` and
`advice`. `modified`, `dirty_paths` (the first 20) and `dirty_count`
describe the working tree, not the tests: changed, untracked and ignored
files other than `target/` (`git status --ignored=matching
--untracked-files=all`). When the working tree differs, advice of type
`modified-source` says "the working tree differs from HEAD in N paths; the
tests ran from HEAD, not from those changes". It does not fail the
profile. When `environment` is not empty, advice of type
`environment-overrides` names its variables: the result holds with those
tools and settings (a substitute `nft` or `pasta`, say), not with the ones
playpen finds by itself. Each row has `id`,
`claim`, `required`, `implementation`, `pending` (the bone that adds its
cases), `evidence`, `prerequisites` and `cases`, as `--list` prints them,
then `status`, `detail` and `results`, one per case. Advice of type
`missing-source`, `missing-fixture` or `not-implemented` names what is
missing.

`--profile native --list` prints the same row fields from the same table
with `selection_check` and `test_threads`. It starts no process and reads
no file. An executable not named `playpen` exits 1 before anything runs;
an invalid `--source` exits 2.

qualify holds an exclusive `flock` on `.playpen-qualify.lock` in the build
cache from before its first cargo call there until its last test ran. A
second qualify meanwhile says that it waits, and waits, so two runs never
build into the cache at once or run each other's tests.

#### Hostile-preview qualification

`--profile hostile-preview` runs the rows a release of the experimental
hostile preview requires (docs/sandbox-plan.md §19.2, §14.18) the same way,
from `tests/hostile_qualify.rs` of the `--source` checkout's HEAD, built
with `--features test-plants`, each case in a `cargo test` of its own and
one microVM at a time. The rows are `HOST-kvm`, `NET-01-ipv4`, `NET-05`,
`VM-03`, `VM-04`, `VM-05`, `S16-jail-teardown`, `S16-receiver-bounds`,
`WORKLOAD-python` and `PLANTS-refused`; `--list` prints each with its
claim and cases. Every row but `HOST-kvm` has a plant case that passes
only when the row's own checks catch the fault it plants. The selection
check reads the launcher's `/proc/PID/exe` and inode while a hostile run is
under way.

Each case first checks the host: `/dev/kvm` opens for reading and writing
and answers `KVM_GET_API_VERSION` with 12, `playpen doctor`'s hostile line
names the subordinate VMM, the guest images match their pins, a systemd
user manager can set a user scope's limits, and `systemd-run`,
`systemctl`, `prlimit`, `pasta`, `unshare` and `/usr/bin/python3` are
present. A case whose check fails reports `missing prerequisite:`, so its
row is `unsupported`, never passed, and the profile fails.
`PLAYPEN_QUALIFY_KVM` names a device for that check in place of
`/dev/kvm`: with `PLAYPEN_QUALIFY_KVM=/dev/null` the selection check and
the eight rows that boot a guest are unsupported; `HOST-kvm` and
`PLANTS-refused`, which boot none, pass but are incomplete, since no
selection check ran; and qualify exits 1.

The cases run the executable under test (`PLAYPEN_BIN`), except these,
which run the test build of the same revision that cargo builds in the
export: the cases that set `PLAYPEN_TEST_HOSTILE_PLANT` (VM-03's
`uncapped-channel`, `uncapped-total` and `mount-export`, VM-04's `keep-vsock-dir` and VM-05's
`extra-vm-key`), and `PLANTS-refused`'s plant. Each names the executable
it ran in its `detail`. `PLANTS-refused` passes only when the executable
under test refuses, as only a test build's and with nothing run, every
plant that the test build of its revision takes (it reads the list from
that build's refusal of an unknown value), and `no-cut`, `no-cut-no-end`
and an unknown name. A test build installed in place of the release
therefore fails the profile.

Read qualification as evidence for the named host scenarios only. The
ordinary Rust unit and integration tests remain useful on constrained hosts,
and portable tests or pure Rust proofs provide separate evidence; neither
should be mistaken for a native scenario marked `executed` here.

### 4.4.2 `playpen cleanup`

```text
playpen cleanup [--quiet] [--format text|pretty|json]
```

Removes what killed `--profile native` runs left in the runs directory of
its own `XDG_CACHE_HOME` (`$XDG_CACHE_HOME/playpen/runs`, or
`~/.cache/playpen/runs` without an absolute one), from inside
their ID mapping, then frees the IDs those runs held once nothing of
theirs is left. A run still alive, or a directory without a lock made less
than 60 s ago (a run being made), is not touched. A run makes its
directory as `forming-...`, takes its lock there, and only then renames it
to `run-...`, so a run's directory never shows without its lock taken; a
`forming-...` directory is left alone for 60 s, and removed after that when
its lock is free. Each native run does the
same as it starts, with `--quiet`, for at most 5 s.

The IDs' locks are shared by every run of the caller, whatever its cache.
A killed run's lock that names the runs directory of another cache, while
its IDs still own a process or a copy there, or while another process
held its lock throughout the sweep's retries though the run that had it
has ended, is reported and not swept:
that cache's cleanup removes it, from the command cleanup names
(`XDG_CACHE_HOME=CACHE playpen cleanup`). A run alive under another
cache is only counted: in `live_elsewhere`, and in the line said when
nothing was left.

Cleanup counts the live runs from the locks it looks at. A run of its own
runs directory is live when the lock of its directory there is held, or
its directory is being made, or it holds the lock of an ID whose file
names that runs directory, as a native run without a workspace copy
does. A run with both is counted once: the launcher's process ID names
both. A native run holds the lock of an ID from before its copy is made
until after its processes are gone, so every live native run of the
caller under the default identity is counted, here or in
`live_elsewhere`. A native run with `--identity caller` and no workspace
copy holds no lock, and is not counted.

In every format the messages go to stderr: what was removed, what could
not be removed and why, the IDs freed or kept, and, without `--quiet`, a
line when nothing was left (with the live runs counted, here and under
other caches, when there are any), one for each ID not judged and one for each
other cache's runs directory with killed runs left. `--quiet` drops those
three kinds of line only. Text and pretty print nothing on stdout.

JSON prints one object on stdout, with or without `--quiet`:

| Field | Type | Meaning |
|---|---|---|
| `runs_dir` | string or null | the runs directory looked at; null when it could not be found (no absolute `XDG_CACHE_HOME` and no home in the account database); `error` says so |
| `removed` | array of strings | the directories of dead runs, removed |
| `not_removed` | array of objects | each dead run's directory, or other entry, that could not be removed: `path` and `error` |
| `live` | number | the runs of this runs directory still alive, or being made, left alone: with a directory there, or holding an ID whose lock names it, each counted once |
| `live_elsewhere` | number | the native runs alive under other caches: those holding an ID whose lock names another runs directory. 0 when the IDs were not looked at |
| `error` | string or null | why the runs directory could not be read; nothing was removed then. An absent runs directory is not an error |
| `ids` | object or null | the IDs of killed runs (below); null when they were not looked at: the caller's subordinate ranges could not be read, `/run/user/UID` is absent or not the caller's alone, or the runs directory could not be found |
| `elsewhere` | array of objects | the runs directories of other caches where killed runs left something, from their IDs' locks (below); empty when none or when the IDs were not looked at |
| `complete` | boolean | true when nothing dead is known to be left, here or elsewhere: the exit status is 0 |
| `advice` | array | empty when complete; otherwise one entry of type `unfinished` when something is left or unread in this runs directory or its IDs, and one entry of type `elsewhere` for each `elsewhere` object |

`ids` has `freed` (user IDs released), `kept` (objects with `uid` and
`error`: IDs that stay out of use), `unjudged` (user IDs whose lock another
playpen process held throughout; a later cleanup looks again), `held`
(user IDs of runs alive now, left alone) and `error` (why the slots could
not be read, else null).

Each `elsewhere` object has `runs_dir`, `command` (the command that sweeps
it, `XDG_CACHE_HOME=CACHE playpen cleanup` with the cache quoted for a
POSIX shell; null when the runs directory is not a cache's `playpen/runs`)
and `ids` (objects with `uid` and `error`: what is left of that ID). An
`elsewhere` advice entry has `runs_dir`, `command` and `message`.

Exit 0 means nothing that killed runs left remains. Exit 1 means something
could not be read or removed, an ID stays out of use, an ID was not
judged, or killed runs of another cache left something: `not_removed`,
`error`, `ids` and `elsewhere` say which.

### 4.5 JSON report fields

For retry decisions, read `startup_evidence`. A value of `not_started`
means refusal before release or an explicit pre-exec failure.
`exec_and_exit` means the exec-error pipe closed cleanly and the
supervisor observed a normal child exit. A signal can close that pipe
before exec; a signaled exit or missing startup evidence is `unknown`.
A command killed at its memory ceiling under `--profile native` is such a
signaled exit: its report names the ceiling in `native.limits_reached`
but claims no IDs for it (`identity_error`), although the start line
named the IDs it was to run with. The kill may have come before exec.
A report with `outcome: "error"` can therefore describe a command that
executed. For a non-idempotent job, retry automatically only on an explicit
`not_started` result. Older reports omit the field.


Written by `run --format json` or `run --report FILE`. Field names are stable.

| Field | Type | Meaning |
|---|---|---|
| `playpen_version` | string | version of playpen |
| `outcome` | `"ran"`, `"refused"`, `"not_started"`, `"error"` | see 4.2 |
| `startup_evidence` | `"not_started"`, `"exec_and_exit"`, `"unknown"` | evidence available for deciding whether a retry is safe |
| `message` | string or null | why, for anything but `"ran"`; with `"ran"`, says so when the `--report` file was replaced while the command ran, and what the teardown could not finish: the run's cgroup not closed, or a process left running because `SIGKILL` did not end it within 2 s (the pass broker, an `nft` that did not answer, or the DNS stub), with its PID and what it was waiting in, or a task of the run that held its PID namespace open 5 s after the namespace's first process began to exit (`a task of the run holds its PID namespace open and was left running: PID N ...`, said on stderr at that moment too; under `--profile observed-native` the service keeps the run open until it ends, and a launch meanwhile is refused naming it); playpen then exits 1 when the command exited 0, whether or not the run had a cgroup of its own. With `--on-drop stop`, it also says why playpen exits 1 when the command exited 0 and the drop counters could not be read at the run's end (section 4.2). It is null otherwise |
| `command` | array of strings | the command line |
| `allowed` | array of strings | approved specs (canonical form once parsed; as typed when refused; with `--pass`, the rules from the pass once loaded) |
| `hosts` | array of strings | `--host` entries as given; then, with `--pass-hosts` and once the pass is loaded, each entry taken from the pass as `NAME=ADDR (pass: LABEL[, LABEL]...)` |
| `until` | string or null | end time (RFC 3339 UTC once parsed; as typed when refused); with `--pass`, `valid_until` or the earlier `--until` |
| `started_at` | string or null | when the supervisor released the command (sent "go"), RFC 3339 UTC like `until`, with the fraction of a second; null when nothing was run |
| `ended_at` | string or null | when the supervisor learned that the command had ended: when it read init's report of the exit status, or, when none came, when the sandbox ended; RFC 3339 UTC; null when nothing was run, and when supervision failed before the supervisor saw the end (`outcome: "error"`) |
| `network` | `"pasta"` or `"none"` | |
| `exit_code` | integer or null | the command's exit status |
| `signal` | integer or null | the signal that killed the command |
| `stopped_by_until` | bool | playpen stopped the command because the end time was reached |
| `stopped_by_pass` | bool | playpen stopped the command after re-reading the pass |
| `stop_reason` | string or null | why playpen stopped the command, when `stopped_by_until`, `stopped_by_pass` or `stopped_by_drop` |
| `enforcement_coverage` | object, if available | selected pass enforcement coverage; omitted when unavailable |
| `pass` | object or null | null without `--pass`; else `{"file", "id", "name", "owner", "digest", "valid_until", "labels"}`: the file as given, the pass id, name, `approval.owner`, `sha256:` digest of the file at start, `valid_until` (RFC 3339 UTC), and the labels in use. When the pass could not be loaded, everything but `file` is null and `labels` is empty. A run that got past its checks also has `directory`: `"hidden"` (by `--hide`, the mount layer or playpen), `"read_only"`, or `"writable"` with `--pass-dir-writable` (4.1, "The pass inside the sandbox"); it is absent from a refusal and from `rules`. With `--pass-broker` it also has `broker`: `{"protocol", "hallpass_revision", "socket", "state_directory", "state_directory_view", "activity"}` ("The pass broker", section 4). `state_directory_view` is `"hidden"` (by playpen, `--hide` or the mount layer). `socket` and `state_directory` are null when the run was refused before they were made. `activity` is what the broker did, `{"connections", "refused_connections", "requests", "recorded", "refused", "errors"}` (spend requests; a batch counts once), or null when the broker did not run or did not say. `end_error`, present only then, says that the broker was left running when the run ended, because `SIGKILL` did not end it within 2 s (in uninterruptible sleep, on a filesystem that does not answer), with its PID and what it was waiting in; `message` says the same and playpen exits 1 |
| `capture` | object or null | null without `--capture` and when nothing was run; else `{"file", "bytes", "sha256"}`: the capture file (absolute), its size, and the SHA-256 of its bytes in lower-case hex as `sha256sum` prints it, read through the descriptor playpen created it with, after pasta has exited. Also null when the file could not be read back; `message` then says why |
| `playpen_exit_status` | integer | the status playpen exits with |
| `dropped` | object or null | `{"packets": N, "destinations": [{"address", "protocol", "port", "packets"}], "destinations_truncated": bool, "destinations_unlisted": N or null, "addresses": [{"address", "protocol", "packets"}] or null, "addresses_truncated": bool, "addresses_unlisted": N or null, "full": [...]}`. `destinations` is the per-port record (the drop sets); `port` is null for protocols other than TCP and UDP. `addresses` is the per-address record (the sets `dropaddr4` and `dropaddr6`): the packets to each address and protocol, any port; null when the table has no such sets. Both lists are sorted by packet count, largest first. `destinations_truncated` and `addresses_truncated` are true when the list does not account for every packet in `packets`, or its consistency cannot be established (always true when `addresses` is null). `destinations_unlisted` and `addresses_unlisted` are the packets in `packets` that are in no entry of the list; null when the listing is inconsistent (and `addresses_unlisted` when `addresses` is null). `full` names each record that holds as many entries as its set's size (1024), so it took no new entry after that: `"destinations_ipv4"`, `"destinations_ipv6"`, `"addresses_ipv4"`, `"addresses_ipv6"`. Packets to a known entry of a full set are still counted there |
| `drop_assertion` | `"pass"`, `"violated"`, or `"unknown"` | present only with `--fail-on-drop` |
| `dropped_error` | string or null | why the counters could not be read; an `nft` that does not answer within 10 s is killed, and one that `SIGKILL` does not end within 2 s is named as left running |
| `uncounted` | string or null | why packets to other hosts may have failed at routing in this run, before the output chain could count them: playpen could not give an address family a default route (section 5, steps 6 and 8). Null when every family had one. With it, `--fail-on-drop` gives `unknown` for a zero count, and `compare` calls the drop evidence incomplete. Not in the shareable report |
| `lookups` | object or null | the names the command looked up: `{"names": [{"name", "count", "mapped"}], "truncated": bool}`, in the order first asked, as shown in "Name lookups" (4.1); `mapped` is true for a `--host` name; null when the command did not run or the record could not be read |
| `lookups_error` | string or null | why the record of names could not be read |
| `contacted` | object or null | present only with `--report-contacts`: `{"destinations": [{"address", "protocol", "port", "packets", "answered", "reset"}], "truncated": bool}`, as shown in "Contacted destinations in private reports"; null when `outcome` is not `"ran"` or the record could not be read |
| `contacted_error` | string or null | present only with `--report-contacts`: why the record of contacted destinations could not be read |
| `refused_after_end` | integer or null | packets the command sent that the firewall refused because the approval had ended: by the time rule from the end second on, or by the cut once playpen stopped the command (section 6.1); for a hostile-preview run with a pass, also those refused because no re-read had confirmed the pass in time. Not part of `dropped`, not unapproved destinations, and not judged by `--fail-on-drop`. Null when the counters could not be read. With `--on-drop` and a tripped cut, the time rule's packets only, and null also when the `cut` counter could not be read: every packet the cut refused came after the trip and is in `egress_cut.refused` |
| `socket_guard` | `"landlock"` or `"mounts_only"` | how host Unix sockets were kept from the command; `"mounts_only"` with `--without-landlock` |
| `vsock` | `"local"`, `"unavailable"`, `"not_confined"`, `"global"`, or null | the VM sockets (AF_VSOCK) of the sandbox, as C read `/proc/sys/net/vsock/ns_mode` in the sandbox's network namespace (section 5, step 4): `"local"`, they reach only VM sockets of the sandbox; `"unavailable"`, the kernel cannot create them; `"not_confined"`, the kernel has them and no VSOCK namespace mode (before Linux 7.0); `"global"`, the sandbox did not get mode `local` and nothing was run (`outcome: "not_started"`). Null when no sandbox namespace was made (a refusal before step 4). Not in the shareable report |
| `launcher_death` | `"pidfd_autokill"`, `"parent_death_signals"`, or absent | under `--profile native`, what ends the run if playpen itself dies: `"pidfd_autokill"`, the kernel (Linux 7.1 and later), because playpen holds the pidfd of the sandbox's first process, created with `CLONE_PIDFD_AUTOKILL` as PID 1 of its own PID namespace; `"parent_death_signals"` on an older kernel, where a chain of parent-death signals and the first process watching playpen's pipe do it. Absent without `--profile native`, and when the run stopped before its command was released. Not in the shareable report |
| `resources` | object or absent | under `--profile native` with ceilings: `memory_max` and `tasks_max` as set, `controllers` (those the user manager delegated), `memory_peak` (bytes) and `tasks_peak`, `oom_kills` (processes the kernel killed for memory, at the ceiling or in a host-wide shortage), `ceiling_ooms` (times the run reached its own memory ceiling; a kill with none of these was for a shortage outside the run, and playpen says so) and `tasks_refused` (task creations refused at the task ceiling), each `null` when it could not be read; `cleanup` when the run's group could not be removed. Absent without the profile, with `--without-limits`, and when the run did not start |
| `without_limits` | `true` or absent | `--without-limits`: a native run with no memory or task ceilings |
| `native` | object or absent | under `--profile native` once the sandbox was set up: what confined the command, as playpen set it up. `profile` (`"native"`); `observation` (always `"self diagnostics"`: playpen reports its own setup) and `effect_coverage` (always `"not_assessed"`: nothing outside the run checked what the command did); `identity` (`"subordinate"` or `"caller"`), `host_uid` and `host_gid` (the command's IDs on the host, as its stage reported them once its privilege drop was verified, and only when `startup_evidence` is `exec_and_exit`; null with `identity_error` otherwise); `root`: `entries` (the entries of `/` inside, as the sandbox listed them once it had entered the root, grants' top directories included; `entries_error` when it did not report them) and `home` (its path, the caller's home path, so that name is visible inside, though nothing of the home is); `landlock`: `abi` (the kernel's), `rules` (each rule as the command's own stage installed it and reported it before it ran the command, in order: `/` with `REFER` only, then each path inside with the names of the file system rights granted beneath it, a file's only those a file can have, every other right denied; `error` when that stage did not report them) and `unix_sockets` (the paths among those rules it may connect a Unix socket at); `seccomp`: `arch`, `instructions` and `digest` (SHA-256 of the filter as the kernel takes it), as the command's stage reported installing it just before it ran the command, or `error` when it did not; `workspace` (with `--workspace-copy` or `--workspace-overlay`, from the removal's outcome: `"copy, discarded"` or `"overlay, discarded"`, or `"copy, left on the host: its removal failed"` or `"overlay, left on the host: its removal failed"`); `limits_reached` (`"memory"` when the memory ceiling killed a process, `"tasks"` when the task ceiling refused one; null with `limits_error` when the cgroup's event counters could not be read). The IDs, the root's entries, the Landlock rules and the seccomp filter are what the sandbox's stages reported having set up; `profile`, the home's path and the Landlock ABI come from playpen itself, and the workspace and ceilings from the run's outcome. Never in the shareable report |
| `workspace` | object or absent | with `--workspace-copy` or `--workspace-overlay` once the workspace was made: `mode` (`"copy"` or `"overlay"`); `lower`, with an overlay only: `"reflink import"`, the run's own import of `source` as the overlay's lower layer, to which the counts below belong; `source` (the host directory, canonical); `input` (always `"captured bytes"`: what the tree held while it was read file by file, so its version is not established); `files` (regular files, a hard-linked one once), `dirs`, `symlinks`, `hard_links`, `bytes` (file content; with an overlay shared with `source`, not written); `copy_ms` (how long the copy or import took); `upper`: `held_in` (always `"memory"`: the overlay's upper layer over the copy or the import, a tmpfs in the run's namespaces that no host path reaches, counted against the memory ceiling), `max_bytes` and `max_inodes` (its bound, from `--write-max`); `skipped` (what was left out, with why); `removed` (whether everything the run made is gone again). Not in the shareable report, which has `workspace_removed` |
| `workload_ids` | object or absent | under `--profile native` with a subordinate ID: `uid` and `gid`, the run's host IDs; `busy` (IDs other runs held), `quarantined` (IDs killed runs left in use), `in_use_elsewhere` (IDs a process not of playpen ran as), `others_in_range` (processes running as other IDs of your ranges), and `release_error` when the ID could not be freed after the run |
| `exposed` | array of strings | every exposed path (`--expose` and `--display`), canonical once checked; the `--expose` values as typed when refused |
| `private_tty` | bool | whether the command had a private controlling terminal: requested with `--private-tty`, or the native profile's default at a prompt |
| `live_drops` | bool | `--live-drops` was given: new dropped destinations were printed on stderr while the command ran. `dropped` is read at teardown either way |
| `display` | bool | `--display` was given |
| `new_session` | bool | the command ran (or would have run) in its own session without a controlling terminal |
| `on_drop` | `"cut"` or `"stop"` | present only with `--on-drop`: its value |
| `egress_cut` | object or null | present only with `--on-drop`. Null when no dropped packet tripped the cut, as far as playpen could read (no reading found it and the `dropped` counter read at teardown is 0 or unreadable). Else `{"tripped_by": [{"address", "protocol", "port", "packets"}], "refused": N}`: the destinations of the packets dropped before the cut closed egress, as in `dropped` (the packet that tripped it, and any sent at the same moment from another CPU; empty when they could not be read), and the packets the cut refused on their way out after that (null when the counter could not be read). `refused` is not part of `dropped` or `refused_after_end`, and not judged by `--fail-on-drop` |
| `stopped_by_drop` | bool | present only with `--on-drop`: playpen stopped the command because a dropped packet tripped `--on-drop stop` |

### Counted-drop assertion

A zero total accompanied by positive per-destination packet counts makes the
assertion indeterminate and the wrapper exits unsuccessfully.

With `--fail-on-drop`, the report includes `drop_assertion`: `pass` for a
known zero total, `violated` for a positive total even with partial detail,
and `unknown` when counters are unavailable, when `uncounted` is set, or
the command did not start.
For a child exit of zero, violated or unknown makes playpen exit 1. A nonzero
child status is retained; signals retain their normal status, and a stop by
expiry or pass revocation cannot become success. Refusal and setup failures
retain their existing statuses. This counts each IP packet to another host
that no grant allows, with `--no-network` too: playpen gives every address
family a default route (section 5), so such a packet reaches the output
chain. It does not count names the stub answered "no such name", Unix
sockets, packets the command could not send at all (a raw socket it may
not open, for example), the IPv6 reports the output chain drops uncounted
(section 6.1), or packets refused after the approval ended
(`refused_after_end`), or packets the cut refused after `--on-drop`
tripped it (`egress_cut.refused`); the packet that tripped it is counted
in `dropped`. Without the
option, the existing exit contract and JSON shape are unchanged.

### Grant use in private reports

Use `--report-grant-use --report FILE` to include `grant_use` in a
successful run's private JSON report. Playpen adds a packet counter before
the accept verdict of each of the first 256 explicit grant rules. Startup
verification checks the counter names and their positions, and the teardown
readback supplies both grant and drop counts. The report contains an ordered
`grants` array and a `truncated` flag when later rules went uninstrumented.
Each row has a one-based ID (`grant_1` and so on) stable for the same ordered
policy, the canonical rule including port range, the source pass label or
null for `--allow`, a `packets` count, and a `state`.

- `observed` means at least one packet reached this grant rule. A failed
  connection can still produce a counted packet.
- `no_observed_match` means the rule's counter was zero.
- `shadowed_or_ambiguous` means the counter was zero and an earlier rule's
  address and port ranges overlap on the same protocol. Rule order decides
  which explicit accept sees each packet. The overlap check conservatively
  ignores individual address exclusions.
- `unavailable` means the counter could not be read for this rule. Its
  `packets` field is null.

Established and related traffic and fixed sandbox exceptions match before
explicit grants. These counters measure packets that reached each explicit
accept rule. They do not measure connections or total bytes exchanged.
A quiet observation alone does not establish that a future run will need
less permission. A `--no-network` report has an empty grant list. Grant
telemetry cannot be combined with `--shareable-report`. Without the option,
the report schema and the installed accept rules are unchanged.

### Contacted destinations in private reports

Use `--report-contacts` with `--report FILE` or `--format json` to include
`contacted` and `contacted_error` in the private report. Without the
option, neither field is in the report and the loaded ruleset does not
change.

With the option, each grant rule ends in `goto contacted` in place of
`accept`. The regular chain `contacted` counts the packet in the counter
`contacted`, adds its destination address, protocol and port to the set
`seen4` (IPv4) or `seen6` (IPv6), and accepts the packet (section 6.1,
item 7). Each set entry has its own packet counter. Each set holds 1024
entries, as the drop sets do.

The input chain also records the replies (section 6.2). Before the rule
that accepts established flows, four rules without a verdict match `ct
state established` and add the reply's source address, protocol and
source port, which is the key of the destination the command contacted:
`answered4` and `answered6` take every TCP or UDP reply, `reset4` and
`reset6` take TCP replies with the RST flag. These four sets have the
shape and the size of the `seen` sets. The start-up check (section 5,
step 6) compares this chain, the counter, the six sets, the four input
rules and the `goto` of every grant, and requires all six sets to be
empty. At teardown, the listing that gives the drop counters also gives
the sets.

`contacted` is `{"destinations": [{"address", "protocol", "port",
"packets", "answered", "reset"}], "truncated": bool}`. The destinations are
sorted by address (IPv4 first), then protocol, then port. `protocol` is
`tcp` or `udp`: grants admit no other protocol.

`answered` is true when the destination sent at least one reply that is
not a TCP reset: a SYN-ACK, data or a UDP datagram. It holds when the
packet count of the destination in `answered*` is above its count in
`reset*`. `reset` is true when the destination sent at least one TCP
reset, which is a refusal. With `answered` false and `reset` true the
destination refused; with both false it sent nothing the command
received: a host that is down, a connection that timed out, a datagram
nobody answered. An ICMP error (port or host unreachable) is not a reply
here: its state is `related`, not `established`, and its source is a
router or the host, with another protocol. So a UDP destination that
refused with an ICMP error has both false. The fields cover all flows of
the run to that destination: `answered` can be true when one flow worked
and another did not.

`packets` counts flow starts, not volume. A grant sees a packet only while
conntrack has seen no reply in its flow, because `ct state
established,related accept` comes before the grants (section 6.1). For
TCP, that is the SYN of each connection, and each retransmitted SYN that
got no answer. For UDP, a flow is conntrack's entry for the two addresses
and the two ports: the first datagram counts, and each later datagram
while the peer has not answered. When conntrack has removed an idle entry,
the next datagram starts a new flow and counts again. ICMP is not
recorded: no grant admits it (section 6.1 says what happens to it).

`truncated` is true when the list can leave out a destination: when more
destinations of one address family reached the chain than a set holds, or
when the entries do not add up to the `contacted` counter, or when the
listing has an entry or a set that playpen cannot read, or lacks one of
the four reply sets, or has a reply from a destination that is not in the
list. A full set does not
change what is admitted: the addition is a rule of its own in the chain,
and a failed addition ends only that rule (DESIGN.md, "Contacted
destinations").

`contacted` is null when `outcome` is not `"ran"` (`contacted_error` is
null too), and when the record could not be read (`contacted_error` says
why). Otherwise `contacted_error` is null. A `--no-network` run has
`{"destinations": [], "truncated": false}`. The record works beside
`--report-grant-use`: a grant's counter comes before its `goto` in the
same rule. With `--on-drop`, the record ends when the cut trips: from
then on the cut rule refuses every packet before the grants (section
6.1), so `contacted` holds what the command reached before its first
unapproved packet. The record cannot be combined with
`--shareable-report`. The
record shows what one run did. One quiet run does not show that a later
run needs less.

### Shareable reports

`--shareable-report --report FILE` writes a separate `playpen-shareable-v1`
JSON object directly. Its only fields are `advice` (always an empty array), `schema`, `outcome`, `exit_code`,
`signal`, `playpen_exit_status`, `network`, `socket_guard`, `stopped_by_until`,
`stopped_by_pass`, `dropped_packets`, `destinations_truncated`, and
`drop_assertion`; with `--on-drop`, also `on_drop` and `stopped_by_drop`
(the same values as in the full report). The two drop fields are null when unavailable; zero is a
known zero. The stop booleans classify expiry and pass stops without copying
free-text reasons. It has no host names: not the `--host` mappings and not
the names the command looked up. The normal full report remains the default and retains its
existing compatibility contract. Future shareable fields require an explicit
allowlist addition and a schema compatibility decision.

```json
{"advice":[],"schema":"playpen-shareable-v1","outcome":"ran","exit_code":0,"signal":null,"playpen_exit_status":0,"network":"pasta","socket_guard":"landlock","stopped_by_until":false,"stopped_by_pass":false,"dropped_packets":0,"destinations_truncated":false,"drop_assertion":null}
```

Decision (`--workspace-copy`, and `--workspace-overlay` alike): `workspace_removed` is added, only when the
option is given, so a shareable report without it is unchanged. It is a
boolean and names no path. A run whose copy could not be removed has
`workspace_removed: false` and a nonzero `playpen_exit_status`, with the
command's own status still in `exit_code`: the copy was promised to be
discarded, and a reader of the shareable report must not see an ordinary
success.

Decision (`started_at`, `ended_at`): not added. The shareable report leaves
out the destinations on purpose. Exact start and end times are a key into
the logs of every destination the command reached, so a reader who has
such logs could find the destinations again. The full report has both
times for the owner. The schema stays `playpen-shareable-v1`, unchanged.
`capture` is never added: the capture holds payloads, and its path and
digest name a file that must not travel with a shared report. `contacted`
is never added either: it lists the destinations.

Decision (`--on-drop`): `on_drop` and `stopped_by_drop` are added, only
when the option is given, so a shareable report without it is unchanged.
A reader needs them to tell a stop by drop from a command that ended by
itself, as the other stop booleans do; whether the cut tripped follows
from `dropped_packets`. `egress_cut` is not added: it names destinations.
The schema stays `playpen-shareable-v1`: no field changes meaning and
none is removed, and readers already ignore unfamiliar fields.

Child output and files created by the caller or child are separate from this
report and may contain sensitive data. Aggregate counts and the occurrence of
stops can themselves disclose information, including timing-related behavior.

### Offline report comparison

`playpen compare BEFORE AFTER [--format json]` reads full 0.1.0 and 0.2.N
reports as inert data (0.2.0 adds only `pass.broker`; a patch release keeps its schema) (at most 1 MiB each). It compares effective grants, network, host
mappings (an entry from `--pass-hosts` counts as its `NAME=ADDR`), exposed
sockets, display and socket guard independently of observed
blocked endpoint tuples. Packet counts do not themselves trigger changes.
When policy differs, `policy_changes` in JSON and `policy-change` lines in
text name each field that differs. A list field (`allowed`, `hosts`,
`exposed`) has `added` and `removed` items; a `hosts` item is `NAME=ADDR`.
`network`, `socket_guard` and `display` have `before` and `after`. A field
that is the same is absent. If only the order of a field's items changed,
`added` and `removed` are empty.
`started_at`, `ended_at` and `capture` are ignored: two runs of the same
policy differ in them by nature. `contacted` and `contacted_error` are
ignored too. Policy differences are shown before the
observations. A newly observed tuple
requires a complete baseline; a no-longer-observed tuple requires a complete
later report and does not mean it is allowed or fixed. Missing or partial
counters, malformed detail, unstarted runs and unsupported/reduced schemas
cannot establish equality. So cannot a report whose `--on-drop` cut
tripped and then refused packets (`egress_cut.refused` not 0, or null):
the cut refuses them before the drop sets, so the report does not say
where they went, and its drop evidence is incomplete. Nor can a report
whose `uncounted` is not null: packets that failed at routing are in no
counter. `on_drop` and `stopped_by_drop` are not policy: they change what is observed, not what
is allowed.

Names looked up without a `--host` mapping are observations too, compared
the same way: `new_unmapped_lookups` needs a complete `lookups` record in
the baseline, and `unmapped_lookups_no_longer_observed` a complete one in
the later report. A record is complete when it is present, not truncated,
from a run that ran, and every entry has a name playpen would show, a
positive count and a `mapped` flag, with no name twice. Lookup counts, and
names that `--host` maps, do not count as changes. Evidence is `complete`
only when both the drop counters and the lookup records of both reports are.

Exit 0 means comparable policy and complete observations with nothing new;
1 means new denials or new unmapped lookups were observed; 2 means
comparison is indeterminate, policy differs without a new observation, or
input is invalid. When new observations and a policy change coexist, exit
1 reports them and the output still marks the policy change.

A hostile-preview report (it has a `hostile` record) is read too. Before
anything else of it is read, `compare` and `suggest` hold it to what the
preview can write (`src/hostile_record.rs`), and refuse anything else as
`invalid-report`, naming the field: `profile` `hostile-preview`, `label`
`experimental`, `observation` `outer boundary`, `not_assessed` its three
entries; no `contacted`, `contacted_error`, `grant_use`, `on_drop`,
`egress_cut`, `stopped_by_drop`, `drop_assertion` or `native`; `lookups`
null, `hosts` and `exposed` empty, `display` false, `network` `pasta`,
`socket_guard` `landlock`, `pass` null or an object; each of `allowed` a
grant; `grant_packets` one count per grant (or none, in a run that did not
run), each null or an unsigned integer, and null for an IPv6 grant;
`cut_packets`, `late_packets` and `lapsed_packets` unsigned integers when
present; `pass_lapse` one of its three values when present; each
export's `result` one of the four. In a run that ran: every export
`match`, `failures` and `teardown.problems` empty, `channel` present,
`exit_claimed` `exit N` (0 to 255) or `signal N` (1 to 64), and
`playpen_exit_status` the status it gives. Its
`hostile_preview` (true when the report has the record, whose `profile`
must be `hostile-preview`) is a policy field, with `before` and `after`,
so a run moved into the guest is a policy change. Its drops are the
forward gate's and are compared as any other's. It has no lookup record,
since the guest resolves names itself, so its evidence is `incomplete`,
and so is that of any comparison with it;
JSON then has an advice of type `not-assessed`, text the lines
`not-assessed  lookups` and `not-assessed  guest-process-attribution`.
Nothing the guest claimed (`exit_claimed`, `channel.guest`, an export's
`claimed`) is compared.

### Suggesting a narrower allow list

```text
playpen suggest REPORT [--format text|pretty|json]
```

Reads one full 0.1.0 or 0.2.N report as inert data (at most 1 MiB), as `compare`
does, and prints the narrowest options that admit what the report's
`contacted` lists:

- one `--allow ADDR:PORT/PROTO` for each destination: one address, one
  port, one protocol, sorted by address, then port, then protocol;
- then one `--host NAME=ADDR` for each entry of the report's `hosts` whose
  address is one of those destinations, in the report's order, once each.
  An entry from `--pass-hosts` counts as its `NAME=ADDR`. The name is
  lower-cased;
- `--no-network` in place of the `--allow` lines when the command
  contacted no destination.

Each printed spec is built from a parsed address, protocol and port, and
each host entry is parsed as `--host` parses it, before it is printed.
Nothing else from the report reaches stdout. An error message shows text
from the report only quoted, with control and format characters escaped.
`suggest` never prints anything wider than the run's own grants: each
destination must be admitted by the report's `allowed`, with the network
and broadcast exclusions of section 6.1. A destination that is not is
refused. The suggestion has only these options. Carry the run's other
options (`--until`, `--expose` and others) yourself.

Text and pretty output print one option per line on stdout, and on stderr
`playpen: caution: this is what one run contacted. One quiet run does not
show that a later run needs less.` So `playpen run $(playpen suggest
REPORT) -- COMMAND` works. No option contains a space. An IPv6 spec
contains `[` and `]`, which a shell can take as a file name pattern: run
`set -f` before such a substitution. With nothing contacted, stderr also
says that `--no-network` admits the same traffic.

A destination whose `answered` is false stays in the list, so the options
are the same as without the mark. stderr then also says `playpen: N of the
destinations above got no usable answer, so the command may not have used
them; they are still listed:` and, one line each, `playpen:   SPEC: no
reply` or `playpen:   SPEC: refused with a TCP reset`. `no reply` is
`answered` and `reset` both false. A report without `answered` (a
hand-written one, or from before the field) has no mark. A report with
`answered` that is not a boolean, or `reset` without `answered`, is
`invalid-report`.

With `--pass` (the report's `pass` is an object), `--allow` cannot be
added beside the pass. `suggest` then prints each destination without
`--allow`: these are the destinations that a narrower pass from its owner
would list. It prints the `--host` lines as above. stderr says so and
names `--only LABEL`, which narrows the pass you have to some of its
destinations. With nothing contacted under a pass, stdout is empty. The
pass id is not printed.

From a hostile-preview report, which has no `contacted` record (its
forward gate counts packets per grant, not per destination), `suggest`
prints each of the run's own grants whose `hostile.grant_packets` count is
above 0, whole, as written in `allowed`; a grant with 0 is left out. A
withheld IPv6 grant (null) is left out. The output is never wider than
what the run enforced: the network and broadcast addresses of every IPv4
network of /30 or broader among the run's grants are excluded from the
other network grants (section 6.1), so leaving out an unused grant can
remove an exclusion from a used one. An unused grant whose network or
broadcast address the run excluded from a printed grant is printed too;
stderr says `playpen: N of the grants above took no packet and are kept
because ...` and lists them, and JSON lists them in `kept_for_edges` with
an advice of type `kept-for-edges`. Under a pass the run's exclusions came
from every destination of the pass, which the report does not record, so
a used IPv4 network grant (not a single address) is refused as
`edges-not-recorded`. stderr says the lines are whole grants. The report is first held to what the preview can write, as for
`compare`; a null count for an IPv4 grant (the counter could not be read)
is refused as `incomplete-record`. No `--host` line is printed, and with no grant used nothing is
printed: the preview does not take `--no-network`. Nothing the guest
claimed is read. JSON has `"granularity": "grant"` and an advice of type
`per-grant`; for any other report it has `"granularity": "destination"`.

JSON: `{"source": "allow" or "pass", "allow": [SPEC...], "hosts":
["NAME=ADDR"...], "no_network": bool, "unanswered": [{"destination": SPEC,
"answer": "no-reply" or "refused"}...], "advice": [...]}`. Under a pass,
`allow` holds the destinations. `unanswered` lists the destinations that
did not answer, in the order of `allow`, and is empty when all did or the
report has no `answered`. The first advice has type `one-run` and the
caution. A second advice has type `pass` or `nothing-contacted` when the
text output prints that note. An advice of type `unanswered` (level
`warn`) has the text that stderr shows.

Exit 0 means printed. Exit 2 means refused, with nothing on stdout. The
error type is `incomplete-record` when `outcome` is not `"ran"`, when the
report has no `contacted` field (the run was without `--report-contacts`),
when `contacted` is null (the record is unavailable; the message gives
`contacted_error`), or when `truncated` is not `false`. It is
`invalid-report` when the file cannot be read, is larger than 1 MiB, is
not JSON or not a full 0.1.0 or 0.2.N report (a shareable report is not), when a
destination is not exactly an address, `tcp` or `udp`, a port, a packet
count and (when the entry has them) the flags `answered` and `reset`, when a destination is listed twice, when a destination is not
admitted by `allowed`, or when `allowed` or `hosts` does not parse.

### Pass enforcement coverage

`--require-enforced` refuses before command execution when a selected pass
destination restricts names or any pass-wide application ceiling is present.
The full report's `enforcement_coverage` identifies packet and time filtering
and lists selected labels and ceiling names requiring external enforcement,
including on this refusal. The refusal message names them too: the labels
with name restrictions and the ceiling names. Informational `hostname` is not a restriction;
`--host` and `--pass-hosts` do not enforce request names. A strict run
rechecks the pass and stops using the existing grace period if unsupported
terms become applicable.
The plan digest includes the strict option and coverage.

### Offline policy examples

`playpen policy-test cases.json --allow 192.0.2.1:443/tcp` evaluates a JSON
array of outbound application tuples without loading nft or sending packets.
Each case has `address`, `protocol` (`tcp` or `udp`), `port`, `expect` (`allow`
or `deny`), and optional `name`. Use `--pass FILE` and optional repeated
`--only LABEL` instead of `--allow` to test a narrowed pass. The pass must be
currently valid. Multicast, unspecified addresses, port zero, and special
kernel traffic are outside this test's scope.

Every case is validated before any result is printed. An invalid case is
refused with exit 2 and a message naming each bad case by number and reason;
nothing is written to stdout. A loopback address (127.0.0.0/8 or `::1`) is not
invalid: the result is `allow` with the reason "the sandbox's own loopback,
always allowed", whatever the grants are, so `expect deny` for it is a mismatch.
An IPv4-mapped IPv6 address (`::ffff:a.b.c.d`) is tested as the IPv4 address,
because the kernel sends that traffic as IPv4.

Text output has one line per case, `NAME: ok, VERDICT (REASON)` or
`NAME: expected X, got Y (REASON)`, with `case N` for an unnamed case, then
`N of M cases matched`. JSON output adds `matched`, `mismatched` and `total` to
the top-level object.

```json
[{"name":"upload","address":"192.0.2.1","protocol":"tcp","port":443,"expect":"allow"},
 {"name":"admin","address":"192.0.2.1","protocol":"tcp","port":8443,"expect":"deny"}]
```

The example exits 0. Changing the admin expectation to `allow` reports the
failed case and exits 1. Invalid input or policy is refused with exit 2. Exit
codes are unchanged, except that a loopback case, which used to exit 2, now
exits 0 or 1 by whether its expectation matches.

### IPv6 pass prefixes

For Hallpass-derived grants, playpen conservatively refuses any IPv6 prefix
that can contain an address Hallpass rejects as IPv4 embedded or transitional.
This includes 6to4, Teredo, SIIT, mapped/compatible, well-known and local-use
NAT64, and ISATAP interface identifiers. ISATAP can occur under many native
prefixes, so a broad prefix may be refused even when its base address is
ordinary; select narrower ranges that cannot contain the pattern. Native
addresses and narrow prefixes outside these classes remain supported. This
check follows the pinned Hallpass predicate and does not recognize provider
specific 6rd, MAP, or network-specific NAT64 prefixes.

### 4.6 Hidden test aids

Not part of the stable interface, hidden from `--help`:

- `run --lo-addr ADDR` adds `ADDR` to the sandbox's `lo` before the
  ruleset is loaded. Used by tests and `doctor` to have destinations that
  exist only inside the sandbox.
- `playpen probe reach|privs|resolve|dns|unix|unix-send|unix-recv-fd|stdout-reconnect|fds|tty|signals|listen|send|interfaces|vsock|reparent` are the checks
  run inside the sandbox by `doctor` and the tests (`interfaces` prints
  the interface names and, in `default_routes`, the interfaces with an
  IPv4 and an IPv6 default route; `privs` tries the changes of 4.4, check
  7; `unix` connects to Unix
  sockets and closes at once, writing nothing; `listen ADDR:PORT/tcp`
  reports connections to a TCP listener, `listen ADDR:PORT/udp` each
  datagram with its payload and the wall-clock time in nanoseconds;
  `dns [--tcp] HEX` sends one DNS message to the stub and describes the
  reply; `vsock [--try PORT]` prints `ns_mode` (the namespace's VSOCK
  mode, or null), `socket` (`"created"`, or why an AF_VSOCK stream socket
  could not be created) and `connect` (with `--try`, whether a connection
  to CID 1 at `PORT` was made, and the error when not), as 4.4, check 9
  uses them).
- `playpen probe send ADDR:PORT/udp [--every-ms MS]` sends the datagram
  `1`, `2`, ... every `MS` milliseconds (default 50) until killed, and
  prints one JSON line per attempt: `seq`, the wall-clock time `at_ns`
  just before the send, `sent`, and `error` when the send failed. Used by
  the tests of the end of egress.
- `PLAYPEN_TEST_HOSTILE_PLANT` plants a fault in `--profile
  hostile-preview` for the tests: `writable-input` configures and binds the
  input drive writable (refused before boot), `keep-vsock-dir` leaves the
  vsock directory (reported not cleaned), `kill-vmm` has playpen kill its
  own run's VMM leaf 2 s after the VMM started (reported failed and
  cleaned), `unreadable-proc` and `unreadable-mountinfo` point the
  teardown's process and mount scans at a path that does not exist, and
  `no-netns-link` keeps playpen from learning the run's network namespace
  (each reported not cleaned), and `fail-signalfd` makes the signalfd for
  the stop signals with the descriptor limit lowered so the call fails
  (refused before anything starts, and cleaned), and `stall-supervisor`
  makes the supervisor stage stop answering at the cut. `private-mount`
  binds `private/self` of the working directory onto itself, in the run's
  mount namespace, and gives `private` mode 0 (a notice; the run passes);
  `private-run-file` binds the VMM's config, a file of the run's, there
  instead (reported not cleaned). `late-renewals` holds the supervisor stage
  up before each send of a renewal while `hold-renewals` is in the working
  directory (it gives the lease up; reported failed and cleaned).
  `late-start` holds that stage up between the lease's grant and the VMM's
  start, before its last look at playpen's requests while `hold-check` is in
  the working directory and after it while `hold-start` is, and before it
  answers the cut while `hold-cut` is (a stop asked for meanwhile still ends
  the VMM, or starts none). `slow-end` holds up the hashing of the images after
  the run while `hold-hash` is in the working directory, and the removal of the
  run's directories while `hold-remove` is (a stop signal meanwhile changes
  nothing; a second one gives up on that step).
  The qualify rows'
  plants (bn-3ngg) remove a defence: `mount-export` bind-mounts the
  guest's output in the run's mount
  namespace, `uncapped-channel` lifts the channel's connection caps,
  `uncapped-total` lifts only its cap on connections in a run, and
  `extra-vm-key` adds an `mmds-config` key to the VM config (refused before
  boot). Every plant exists only in a test build, one built with the cargo
  feature `test-plants`: any other build, the default `cargo build` and
  `cargo run` and the release among them, refuses every value, named,
  before anything of the host is decided, whatever the grants, so an
  inherited value can neither weaken a real run nor leave anything behind,
  and `packaging/build-release.sh` checks that its build does. In a test
  build the four that remove a defence record a planted fault, so such a
  run fails, `private-mount` fails none, and the other eleven fail a run only
  when their effect occurs; those four are refused unless every grant lies in
  198.51.100.0/24 (TEST-NET-2). The `qualify` rows build their planted
  cases' playpen with the feature, from the revision they qualify. No build
  has a plant that skips the cut or the approval's end: a test build is a
  standalone executable too, and NET-05's plants judge a defended run as if
  its cut came late instead. A test build refuses any other value, and
  names the plants it takes.
- `run --pass-recheck-ms MS` re-reads the pass every `MS` milliseconds
  instead of every 2 seconds. Clamped to 50 ms .. 2 s, so it can only make
  the re-read more frequent. Used by the tests.

## 5. Start-up sequence

Each step either succeeds or stops the run with a message that ends
`nothing was run`; the command is never started after a failed step.

Every program a step runs has a bound from what it does, from the start
of its exec to its end (bn-3cwg, bn-1nil):
`newuidmap` and `newgidmap` 5 s each, `pasta` 10 s, `busctl` 15 s (its
own D-Bus timeout 10 s), the overlay check 10 s, the HTTP fixture's
launcher 5 s, `mke2fs` for the hostile preview's input image 60 s and
1 s more per 16 MiB of the tree. Each runs in playpen's own process
group, so a kill of that group reaches it too. Past its bound the
program is killed with what it started (found by parentage when the bound
passes, so one in a session of its own too), and the message names it,
as in `pasta did not come up: PATH did not finish in time and was
killed`; one that `SIGKILL` does not end within 2 s (in uninterruptible
sleep) is left running and named with its PID and what it waits in (`it
was left running: PID N had not ended 2000 ms after SIGKILL: it is in
uninterruptible sleep (state D, waiting in WCHAN) ...`). So a tool that
sticks once started costs the operator its bound and a refusal that says
which.

Its start is inside that bound. A program whose exec stalls on a
filesystem that stops answering reads (a hung FUSE or NFS mount holding
the program or its interpreter) is past its bound killed and named as
`PATH did not start in time (its exec had not finished) and was killed`;
such an exec does not end on `SIGKILL` until the filesystem answers or
goes, so it is left running and named in state D as above. A program
keeps none of playpen's descriptors but its standard input, output and
error and the pipe that says how its exec went, so one stuck in its exec
holds no pipe a part of playpen waits to see the end of. A program that
cannot be run is refused as `PATH cannot be run: ERROR`.

playpen starts itself twice under the same rules: for the removal of what
killed runs left (5 s, its exec included; what it says is passed on to
stderr) and for the HTTP fixture's server, whose exec has 5 s and is
otherwise refused as `the HTTP fixture (PATH probe http-fixture) did not
start within 5 s (its exec had not finished)`. The fixture's launcher,
which forks that server and exits, has the same 5 s, and past them the
refusal is `the HTTP fixture's launcher (PATH probe http-fixture) did not
end within 5 s and was killed`.

A program playpen starts keeps playpen's signal mask. So a `SIGINT`,
`SIGTERM` or `SIGHUP` sent to playpen's process group (a Ctrl-C) while
`pasta` starts does not end `pasta`: the run goes on to the command's
start and ends by that signal, with exit status 130, 143 or 129.

Finding a tool on `PATH` (step 2, and `busctl`, `newuidmap`,
`newgidmap` and `mke2fs` where a step needs them) checks each candidate
path in a child process, within 5 s: past it the child is killed and the
refusal names the path, as in `cannot look for pasta: checking DIR/pasta
did not finish within 5 s and was killed`, with the child named in state
D when it is left. That child holds none of playpen's descriptors but the
pipe it answers on, so whoever reads playpen's output or `--events-fd`
sees their end when playpen exits, even with the child left. A tool set by its `PLAYPEN_*` variable is taken as it
is, unchecked, and is bounded when it is run.

pasta leaves a daemon in a session of its own, which killing pasta
does not reach. When pasta's start fails (past its bound, as when the
daemon keeps one of its output pipes, or with an error), playpen reads
pasta's PID file before removing it, and when that PID is still a live
pasta it sends SIGTERM, then SIGKILL, 1 s each. The refusal says `its
daemon (PID N) was stopped` (or `was killed`), or `its daemon was left
running: PID N ...` for one that outlives both.

1. **Check the request** (CLI): load and check the pass (with `--pass`),
   parse every spec, `--host` and `--until`, check every `--expose` path
   and find the display sockets for `--display`, check standard input,
   output and error; apply the refusals in 4.1. Then create the
   `--capture` file. Policy failures exit 2. (The `--report` file was
   created before this step. With `--pass`, the pass's directory is opened
   here and held for the re-reads.)
2. **Find the tools**: `nft`, and `pasta` unless `--no-network`, each
   search within 5 s (above).
3. **Check the process**: exactly one thread (required for creating a user
   namespace) and not root; Landlock ABI 9 unless `--without-landlock`.
   Mark every descriptor above 2 close-on-exec. Block the forwarded
   signals, SIGCHLD and the job-control signals (SIGTSTP, SIGCONT,
   SIGTTIN, SIGTTOU), to be read from a signalfd. Then, before any
   sandbox namespace exists, **load `vsock` where it is not loaded**: when
   `/proc/sys/net/vsock/` is absent, P creates one AF_VSOCK stream socket
   and closes it at once, which makes the kernel load the module (the
   autoload any process can trigger; no `modprobe`, no privilege). P notes
   what the kernel offers: the VSOCK namespace mode (the directory exists
   now), VM sockets without the mode (the socket was created and the
   directory is still absent: before Linux 7.0), or no VM sockets (the
   socket could not be created). Nothing here stops the run.
4. **C: create the user and network namespaces.** Fork a child C. C sets
   "die with parent", sets the soft and hard core-file limit
   (`RLIMIT_CORE`) to 1 byte, which every process of the sandbox inherits
   and none can raise (a limit of 1, unlike 0, also stops a `core_pattern`
   that pipes to a handler such as systemd-coredump; a `core_pattern` that
   is a coredump socket is not stopped by any limit: section 8), unshares a
   user and a network namespace, and maps
   root inside to the caller (`setgroups` denied, single-id uid and gid
   maps). This network namespace is an intermediate one: where
   `/proc/sys/net/vsock/child_ns_mode` exists, C writes `local` to it (a
   write that fails is not an error yet, and when this namespace is
   `local` already its children are `local` anyway). Then C unshares a
   second network namespace, the sandbox's, and leaves the intermediate
   one, which no process or file holds and the kernel frees. Everything
   from here on (`lo`, the ruleset, the discard interface, pasta, D, S, I,
   X and the command) is in the sandbox's namespace. C reads
   `/proc/sys/net/vsock/ns_mode` there and tells P the mode (the report's
   `vsock`): `local`; `unavailable` when the file is absent and P found no
   VM sockets; `not_confined` when it is absent and P found VM sockets
   without the mode; `global` for anything else (the value `global`,
   another value, a file that cannot be read, or a file that was there
   for P and is gone, since a module loaded again later would leave the
   namespace `global`). `global` stops the run, with the reason the write
   failed when it did (P also refuses a "ready" without a mode, or with
   `global`). C then brings `lo` up through netlink and adds any
   `--lo-addr`.
5. **C: load the ruleset** by running `nft -f -` with the ruleset on
   stdin. A non-zero exit stops the run. So does a load that has not
   finished within 10 s: `nft` is killed with its process group, and the
   refusal says `NFT did not load the ruleset within 10 s and was killed`,
   with, when `SIGKILL` did not end it, `; it was left running: PID N had
   not ended ...` (the run's setup has 30 s in all, so a load that does
   not answer is said as such).
6. **C: verify the ruleset.** Compare `nft --json list table inet playpen`
   with the approved policy. The comparator checks the table family, the
   filter hooks, priorities and drop policies, ordered matches and verdicts
   in all chains, and the drop-accounting declarations and rules. Supported
   schema-1 expressions cover connection state, interfaces, IP addresses
   and prefixes, IPv6 hop limits and ICMP types, transport ports and ranges,
   the packet mark against the `cut` set, the time, set additions, counters
   and verdicts, `goto contacted` among them. The `cut` set must be empty.
   With `--report-contacts`, the `contacted` chain, its counter and the
   `seen4` and `seen6` sets, the four reply rules of the input chain and the
   sets `answered4`, `answered6`, `reset4` and `reset6` are compared too,
   and all six sets must be empty.
   With `--on-drop`, the tripwire and the size of the `cut` set are
   compared too (section 6.1). `nft --json` prints the time
   rule's operand as a date without an offset (`"2026-12-01 12:34:56"`) in
   the time zone of the `nft` process, so C lists the table with
   `TZ=UTC0` and reads that date as UTC; the time rule must be at exactly
   the end second. Handles and changing counter values
   are ignored. Unknown material expressions stop setup. Until this point
   the namespace has only `lo`. Playpen relies on the kernel and the
   configured nft binary to report the installed table faithfully. With
   `--no-network`, C then adds the discard interface: `discard0`, of kind
   `dummy`, up, with the addresses `192.0.0.8/32` and `100:0:0:1::8/128`
   (no duplicate address detection) and an IPv4 and an IPv6 default route
   through it with no gateway. A failure does not stop the run: C reports
   `uncounted WHY` and goes on, and P prints the NOTE of 4.1 after the
   start line. Only then does C report "ready".
7. **P: attach pasta** (unless `--no-network`) to C's namespaces with the
   options in section 6.3 (pasta is given C's PID, so it joins C's user
   namespace and the network namespace C is in: the sandbox's, not the
   intermediate one), and wait for it to exit 0 (it daemonizes after
   configuring the namespace). Failure stops the run. With `--capture`, P
   checks that pasta wrote the pcap header into the capture file. P
   checks the end time has not passed while setting up and, with
   `--pass`, re-reads the pass
   once, prints the start line, and tells C to go. That moment is the
   report's `started_at`. (Steps 4 to 6 must finish within 30 seconds.)
8. **C adds missing default routes, makes itself non-dumpable and starts
   the DNS stub D.** With pasta, C first reads its default routes
   (`/proc/net/route`, `/proc/net/ipv6_route`). pasta copies the host's
   default route for each family; it makes none for a family the host has
   an address but no default route for. For each family without one, C
   adds a default route through pasta's interface with no gateway. A
   failure does not stop the run: C reports `uncounted WHY`, as in step 6.
   Then it checks for approved addresses that are the sandbox's own
   (section 8). D sets
   "die with parent", makes itself non-dumpable, binds 127.0.0.1 port 53
   for UDP and TCP (C's root in the user namespace may bind ports below
   1024), then clears every capability set, sets `no_new_privs`, checks
   that raw sockets and a netlink link change are refused, closes every
   other descriptor, and reports "ready". D stays in C's PID namespace:
   the command cannot see it in `/proc` or signal it. Then C forks S,
   which keeps no handle on D and unshares a PID
   namespace and forks I, its PID 1. I unshares a mount and an IPC
   namespace, makes all mounts private, and mounts a fresh `/proc`. Then,
   in this order (each failure stops the run): it opens every exposed path
   and, with `--without-landlock`, finds the sockets to cover, both in the
   host's view of the tree; binds the generated `/etc/hosts`,
   `/etc/resolv.conf` and `/etc/nsswitch.conf` read-only over the host's;
   with `--pass`, makes the pass's directory read-only or hides it (4.1,
   "The pass inside the sandbox"; a missing directory stops the run);
   replaces the directories of section 7 with private ones and mounts a
   fresh `/dev/mqueue`; covers the sockets found; binds every exposed path
   that is now hidden back into place; and applies `--hide`, then hides
   playpen's own files the same way: the `--capture` file, the pass, its
   `.ledger` when there is one, and the `--report` file when it is a
   regular file.
9. **X: drop privileges.** I forks X. X unshares a nested user namespace,
   maps the caller's uid and gid to the outer root, sets uid and gid,
   clears all capability sets, sets `no_new_privs`, and verifies: all of
   CapInh, CapPrm, CapEff and CapAmb are zero, NoNewPrivs is 1, the uid and
   gid are the caller's, raw IPv4, raw IPv6 and packet sockets cannot be
   opened, and a netlink link change is refused with `EPERM`. Any failure
   stops the run. Unless `--without-landlock`, X then restricts itself
   with Landlock: no connection to Unix sockets created outside, except
   below exposed paths; abstract sockets scoped. In a new session X calls
   `setsid`.
10. **X: exec the command.** If `exec` fails (for example the command does
    not exist), the run stops with `cannot run ...; nothing was run`
    (exit 1). Otherwise I reports "started".

While the command runs, P forwards SIGINT, SIGTERM, SIGHUP, SIGQUIT,
SIGUSR1, SIGUSR2 and SIGWINCH from other processes to I, one byte per
signal on their control pipe. I also accepts those signals directly from
other processes in its PID namespace. Signal routing depends on the job:

| Job | Target of a forwarded signal | External signal sent to P's group |
| --- | --- | --- |
| No controlling terminal | Workload's current process group | P forwards one copy |
| `--new-session` (explicit or automatic) | Workload's initial session process group | P forwards one copy |
| `--private-tty` | Private terminal foreground group | P forwards one copy |
| Attached to the caller's terminal | Workload PID | The kernel delivers the workload's copy; P forwards one only if the workload has left P's group |

In an attached job P has a second child, the witness W, in its own process
group, and I leaves that group, and the caller's session, once the command
is forked. A signal P receives from `kill` was sent to the whole group
when W received it too and I did not; to P alone when W did not; to
playpen's processes one by one (`killall playpen`) when both did. P
forwards the last two. A signal sent to P and W and not to I (by PID, or
by name within P's group, session or terminal) is taken for the group's
and is not forwarded. Without W (it could not be started, or stopped
answering) P forwards every signal, so a workload in P's group gets a
group's signal twice.

The supervisor's controlling terminal determines the default even when
stdin, stdout and stderr are redirected. In an attached job the kernel
delivers terminal-generated signals to the foreground group directly. In a
new session P forwards those signals. In an attached job P forwards a
SIGHUP from the kernel (the session leader exited, or the shell's death
orphaned P's group with a stopped member) as a group's signal: only if the
workload has left P's group. Standard signals of the same kind can
coalesce while pending. With a private terminal, a nested foreground job
receives its keyboard interrupts and stops through that terminal.
On a top-level SIGTSTP, P asks I to stop every
process in the sandbox that is not stopped already, then stops itself; on
SIGCONT it asks I to continue them. P sends I one byte every second; after
5 seconds without any, I stops the sandbox's processes itself until the
next one (section 4.1). I reaps orphaned processes.

C waits for S and, at the same time, reads a third pipe from P that I never
sees. When P stops the command because the approval ended or a re-read
withdrew the pass, it writes one byte there; C adds the cut (section 6.1)
and answers `cut`, or `cuterr WHY` when `nft` failed, on the pipe it
reports on. P prints the notice and sends SIGTERM only after `cut`. On
`cuterr`, or no answer within 2 seconds, P prints that egress could not be
closed and sends SIGKILL to I at once. If the sandbox has ended before it
answers, there is nothing left to cut.

With `--events-fd`, `--live-drops` or `--on-drop`, C also reads the
`dropped` counter every 2 seconds on a fixed schedule from the moment it has forked S
(`nft --json list counter inet playpen dropped`). When the count moved
since its last listing, it lists the table and sends each destination it
has not sent before on the pipe it reports on, as `denied JSON` (address,
protocol, port, packets and record). When a family's drop set is full, it
also sends each entry of that family's per-address set whose address and
protocol no line has named, with `port` null and `record` `"address"`.
It does not for a family whose drop set has room: an address entry there
without its destination is a packet that came between the two sets'
listings, and the next listing has its destination. A reading that fails
sends `deniederr WHY`
once, and C tries again at the next interval. P passes each new
destination on as a `denied` record and, with `--live-drops`, a line
(4.1, "Drops while the command runs"). A `CUT` byte that comes during a
reading is answered when the reading ends: up to about 40 ms with all
four sets full, well inside P's 2 seconds.

With `--on-drop`, C reads the counter on the same schedule, and C's
readback at start expects the tripwire (section 6.1). The first reading
that finds `dropped` above 0 also sends `tripped JSON`, after that
reading's `denied` lines: the destinations of its listing, at most 8, so
that the line stays one write (an empty list when the listing failed). P
acts on the first such line only, and only while it is not stopping the
command and has not read its exit status. With `stop` it sends `CUT`
(C adds the element again, which changes nothing, and answers `cut`),
prints the notice, and stops the command as at the end time; with `cut`
it prints the notice. At teardown C also sends `cutcount N`, the `cut`
counter alone, with every run; P uses it only with `--on-drop`.

If any step before the command starts fails and
`kernel.apparmor_restrict_unprivileged_userns` is 1, the message adds that
AppArmor's restriction is the likely cause and what an administrator can do
(the profile Playpen ships, `packaging/apparmor/playpen`, or the sysctl
set to 0).

**Teardown.** When the command exits, I reports its status and exits; the
kernel kills every process left in the PID namespace. The moment P reads
that status is the report's `ended_at`. C then closes D's
control pipe; D stops and sends its record of names (within 2 seconds, or
C kills it and reports why). C reports the record, lists the table again to
read the counters (`dropped`, the drop sets, the per-address sets, the grant counters, `late`
and `cut`, and with `--report-contacts` the `contacted` counter and the
`seen4`, `seen6`, `answered4`, `answered6`, `reset4` and `reset6` sets),
reports them, and exits. P stops pasta
if it is still running (pasta also exits when the namespace's process is
gone; it looks once a second), removes pasta's PID file and its private
directory, prints the summary, writes the report, and exits. Before it
writes the report P checks that the `--report` path still leads to the
file it created, and writes the report there again when not (section
4.1, `--report`). With
`--capture`, P first waits up to 2 seconds for pasta to exit by itself,
sends SIGTERM only after that, and reads the capture's size and digest
once pasta is gone.

If playpen itself is killed, each stage dies with its parent
(`PR_SET_PDEATHSIG`), and I exits when its pipe from P closes, so the
sandbox goes with it. Only the directory of pasta's PID file is left, and
the capture file without a report; pasta exits by itself within a second
of C, between two packets.

## 6. What is allowed and dropped

### 6.1 Output chain (policy drop)

In this order:

1. loopback inside the sandbox: destination `127.0.0.0/8` or `::1` on `lo`
   accepted;
2. kernel-generated IPv6 MLD reports and router solicitations to
   `ff02::/16` dropped without being counted;
3. with an end time only, the time rule: `meta time >= END-SECOND counter
   name "late" drop`, where END-SECOND is the end time rounded down to a
   whole second, in seconds since 1970 (at most 18446744073, in 2554, the
   largest nftables can hold). From that second on, every packet not
   accepted by 1 is dropped, whatever else would accept it. A send fails
   with "Operation not permitted"; a TCP connect waits for its timeout. The
   rule reads the wall clock (`CLOCK_REALTIME`) of the moment the packet is
   filtered;
4. the cut: `meta mark @cut counter name "cut" drop`. The set `cut` (type
   `mark`) is empty at start. When playpen stops the command because the
   approval ended or a re-read withdrew the pass, C adds the element `0`
   (`nft add element inet playpen cut { 0 }`). The command cannot set a
   packet mark, so every packet has mark 0, and from then on every packet
   not accepted by 1 is dropped. Nothing else is changed in the ruleset
   while the command runs;
5. `ct state established,related` accepted (replies, and ICMP errors for
   accepted flows). It comes after 3 and 4, so neither an open connection
   nor a reply outlives the approval;
6. IPv6 neighbour solicitation and advertisement with hop limit 255
   accepted (address resolution with pasta's side of the link);
7. one accept rule per `--allow`: destination address or network,
   protocol, destination port range. A rule for an IPv4 network does not
   accept the network address and the broadcast (all-ones) address of any
   listed network of /30 or broader (`ip daddr NET ip daddr != { ... }`):
   they are not hosts, and a packet to the all-ones address may reach every
   host on the network. They fall through to 8 like any other unapproved
   destination. For a pass, the listed networks used for these exclusions
   include unselected destinations. An address listed on its own (`203.0.113.255:443/tcp`) is a
   host and is accepted on that rule's ports and protocol. /31 and /32 and
   IPv6 networks have no such addresses. Hallpass also refuses an edge
   address (`network-or-broadcast`) unless the full pass lists it as a
   single host. With `--report-contacts` each of these rules ends in `goto
   contacted` in place of `accept`. The regular chain `contacted` has four
   rules: `counter name "contacted"`; `meta nfproto ipv4 add @seen4 { ip
   daddr . meta l4proto . th dport }`; the same for IPv6 and `@seen6`; and
   `accept`. A full set makes its addition fail, which ends only that rule,
   so the packet is still accepted. The input chain gets four more rules
   (section 6.2);
8. everything else: added to the per-destination set of its family with a
   counter (`drop4` or `drop6`: address, protocol, port; port 0 for
   protocols other than TCP and UDP), added to the per-address set of its
   family with a counter (`dropaddr4` or `dropaddr6`: address and
   protocol, `meta nfproto ipv4 add @dropaddr4 { ip daddr . meta l4proto
   }`), counted in the `dropped` counter, and rejected with ICMP
   administratively prohibited. Each set holds 1024 entries. Each
   addition is a rule of its own: a full set makes its addition fail,
   which ends only that rule, so the packet is still counted and
   rejected. An entry already in a full set still counts its packets.

With `--on-drop` (either value), 8 differs, and nothing else but the
declared size of the `cut` set (`size 65535`, the size nft gives a set a
rule adds to): after the drop sets the packet adds the element `0` to the
`cut` set (`add @cut { 0 }`), then it is counted in `dropped`, then
dropped instead of rejected. So the first packet that reaches 8 closes all
egress, as C's `nft add element` does, and every later packet but
loopback meets 4 first. A send fails with "Operation not permitted"; a TCP
connect waits for its timeout. With `--report-contacts` as well, 7
and 8 each have their own change: an approved packet goes to `contacted`
until the trip, and after it 4 refuses every packet before 7, so the
record ends at the first unapproved packet. `playpen rules --on-drop cut`
prints:

```text
		meta nfproto ipv6 meta l4proto != { tcp, udp } add @drop6 { ip6 daddr . meta l4proto . 0 }
		meta nfproto ipv4 add @dropaddr4 { ip daddr . meta l4proto }
		meta nfproto ipv6 add @dropaddr6 { ip6 daddr . meta l4proto }
		# --on-drop: the first packet that gets here closes all egress, and is dropped.
		add @cut { 0 }
		counter name "dropped"
		drop
```

The packets counted by `late` and `cut` are reported together as
`refused_after_end` (section 4.5). A packet meets at most one of the two
rules, so none is counted twice. After the end, a packet to an unapproved
destination is refused by 3 or 4 and counted there, not in `dropped`.
With `--on-drop` and a tripped cut, the `cut` packets are reported as
`egress_cut.refused` instead, and `refused_after_end` has the `late`
packets only.

The finite packet-scope regression builds 255 valid full passes from an
eight-destination universe and checks all 6,305 nonempty full-pass/subset
pairs. It exercises every address inside the fixture's IPv4 and native
IPv6 networks, adjacent outside representatives, both transports, and
port values 1–8, 441–447 and 65533–65535. These sample both sides of each
port boundary and all intervening partitions. CLI omission of `--only`
selects the full pass. The empty mathematical selection is checked as an
empty approval. The comparison evaluates explicit grants at a fixed valid
time. It excludes the fixed sandbox exceptions above and application
fields such as host names and request budgets. IPv6 transition forms are
outside this finite check.

So by default:

| Traffic | Default |
|---|---|
| IPv4 and IPv6 to unapproved destinations | dropped and counted (TCP connect fails with "No route to host" over IPv4 and "Permission denied" over IPv6, UDP send with "Operation not permitted"); also with `--no-network`, and for a family this host has no default route for (section 5, steps 6 and 8) |
| approved destinations in a family this host has no default route for | sent to pasta, which cannot reach them from the host: a TCP connect fails with "Connection refused", a UDP datagram is lost; not counted as dropped |
| ICMP and ICMPv6 (ping and others) | dropped and counted; cannot be approved |
| DNS | no DNS: the only nameserver is the stub on the sandbox loopback (127.0.0.1 port 53), which answers `--host` names, says every other name does not exist, and forwards nothing; it is loopback, so it still answers after the approval ends; port 53 elsewhere is not approved unless you approve it |
| the host's loopback | unreachable: pasta maps nothing to it and forwards no loopback ports |
| the sandbox's own loopback (`127.0.0.0/8`, `::1`) | allowed, also after the approval ends |
| everything but loopback, after the approval ended or the cut | dropped and counted in `refused_after_end` |
| with `--on-drop`: the first unapproved packet | dropped and counted (UDP send fails with "Operation not permitted", TCP connect waits for its timeout); it closes all egress like the cut |
| with `--on-drop`: everything but loopback after that packet | dropped and counted in `egress_cut.refused` |
| the sandbox's own non-loopback addresses (copied by pasta from the host) | treated like any other destination: only if approved; such traffic stays inside the sandbox anyway |

### 6.2 Input chain (policy drop) and forward chain (policy drop)

Input, in this order: accepts anything arriving on `lo`; with an end
time, drops everything else from the end second on (`meta time >=
END-SECOND drop`); drops everything else once the cut is in place (`meta
mark @cut drop`); with `--report-contacts`, four rules without a verdict
that record replies (below); accepts established/related traffic and IPv6 neighbour
solicitation/advertisement with hop limit 255. So nothing from outside can
open a connection to the command, and after the approval ends nothing from
outside reaches it. The two input rules have no counter: what arrives was
not sent by the command. Forward accepts nothing.

With `--report-contacts`, four rules come just before the established
rule: `ct state established meta nfproto ipv4 meta l4proto { tcp, udp }
add @answered4 { ip saddr . meta l4proto . th sport }`; `ct state
established meta nfproto ipv4 tcp flags & rst == rst add @reset4 { ip
saddr . meta l4proto . th sport }`; and the two for IPv6 with `ip6 saddr`,
`@answered6` and `@reset6`. They end no packet: the established rule
still accepts it. A reply is `established` only when it comes from the
address and port the command sent to, so its source is the destination
(`th sport`; nft prints `tcp sport` in the reset rule). Only replies
reach them, because nothing can open a connection to the command.

### 6.3 pasta options

`--config-net --quiet --tcp-ports none --udp-ports none --tcp-ns none
--udp-ns none --map-host-loopback none --dns none --search none --no-dhcp
--no-dhcpv6 --no-ra --pid FILE PID`, where `FILE` is in a new private
directory (mode 0700) under `$XDG_RUNTIME_DIR` (or the temporary directory)
and `PID` is C. With `--capture`, also `--pcap NAME` before `PID`, where
`NAME` is the capture file's bare name and pasta starts in the capture's
directory, reached through the descriptor playpen holds for it.

## 7. Files the command sees differently

- `/etc/hosts`: `127.0.0.1` and `::1` as `localhost` (plus the machine's
  host name if it is a valid host name), then one line per `--host`, then
  one line per entry from `--pass-hosts`.
- `/etc/resolv.conf`: comments, `nameserver 127.0.0.1` (the stub),
  `search .` (no search list, so a name is not also asked for with the
  machine's own domain appended) and `options timeout:1 attempts:1`. (Not
  bound if the host has none; glibc then asks 127.0.0.1 all the same.)
- `/etc/nsswitch.conf`: the host's file with its `hosts:` line replaced by
  `hosts: files dns`: the generated `/etc/hosts`, then the stub. The host's
  other sources (`resolve`, `mdns`, `myhostname`, `mymachines` and the
  like) are left out. (Not bound if the host has none; glibc's default
  then asks the stub first.)
- `/proc`: the sandbox's own PID namespace.
- Replaced by fresh, empty, writable private directories (tmpfs) with the
  host directory's mode, if present; what the command writes there is gone
  after the run:
  - `/run/user`, containing only `/run/user/UID` (mode 0700, owned by the
    caller), and `XDG_RUNTIME_DIR` if it is set and elsewhere;
  - `/tmp/.X11-unix`, `/tmp/.ICE-unix`, `/tmp/.XIM-unix`,
    `/tmp/.font-unix`, `/tmp/tmux-UID`;
  - `/dev/shm`.
- `/dev/mqueue`: the sandbox's own message queues (fresh mqueue mount).
- `/tmp`, `/var/tmp`, the home directory and everything else: the host's.
  Host sockets in them are visible but refused (Landlock).
- With `--without-landlock`: also every socket under `/run`, `/tmp` and
  `/var/tmp` found at start has `/dev/null` bound over it.
- Exposed paths: bound back at their own path.
- `--hide` paths: `/dev/null` or an empty read-only tmpfs.
- playpen's own files, as with `--hide`: the `--capture` file, the pass
  and its `.ledger` (with `--pass`), and the `--report` file when it is a
  regular file. Each is `/dev/null`. The pass stays `/dev/null` only until
  an edit on the host replaces the file (section 4.1).
- With `--pass`, the pass's directory, unless it is hidden already or
  `--pass-dir-writable` is given: an empty read-only tmpfs when it holds
  nothing but the pass and playpen's own files, else the host's directory,
  read-only (section 4.1).
- With `--pass`, every directory from the one below `/` down to the pass's
  directory, and with `--pass-broker` down to the hallpass state
  directory: the host's, bound onto itself, so it cannot be renamed or
  removed (section 4.1).
- With `--pass-broker`, the hallpass state directory: an empty read-only
  tmpfs, unless it is hidden already.
- Renames and hard links into another directory work as on the host.
  Under Landlock, one from outside into an exposed directory fails with
  `EXDEV`: below an exposed directory every file may be connected to, and
  Landlock refuses a rename or link that gives a file a right it did not
  have. A rename within one directory is not affected.

Inside, the command's uid and gid are the caller's; other users and groups
show as `nobody`.

## 8. Threat model and known limits

Guarded against: accidental or misconfigured traffic, redirects and name
resolution to unapproved places, attempts that would fail at routing (with
`--no-network`, or in a family this host has no default route for: they
are refused and counted), the command's children and daemons, the
command trying to change the firewall, interfaces, addresses or routes, open raw
sockets, or join another network namespace, the command reading or
replacing the pass, its ledger, the `--report` file or the `--capture`
file, or changing the pass's directory (within the limits below), and the
command reaching the
host's network through a host daemon's Unix socket, an inherited
descriptor, a socket on standard input or output, host IPC, the display
server (unless `--display`) or the terminal's input queue. Also the
command's VM sockets (AF_VSOCK) reaching the hypervisor, the machine's VMs
or VM-socket listeners outside the sandbox, on kernels with a VSOCK
namespace mode (Linux 7.0 and later): the sandbox's network namespace has
mode `local`
([`ns_mode`](https://docs.kernel.org/admin-guide/sysctl/net.html#ns-mode)),
and a run whose namespace did not get it is not started (section 5, steps
3 and 4).

Not guarded against, or known limits:

- non-IP socket families other than AF_VSOCK. The nft table filters IPv4
  and IPv6, Landlock separately guards pathname Unix sockets, and VSOCK
  mode `local` keeps VM sockets inside the sandbox. Playpen checks
  inherited descriptors but does not impose a family allowlist on new
  sockets. Before Linux 7.2 (measured on 7.1.4), AF_QIPCRTR sockets reach
  the machine's QRTR ports from the sandbox. DESIGN.md ("Socket
  families") has the measurements;
- VM sockets (AF_VSOCK) where the kernel cannot confine them, or where
  `vsock` is loaded only after the sandbox's namespace exists. A
  namespace takes its mode from its creator's
  [`child_ns_mode`](https://docs.kernel.org/admin-guide/sysctl/net.html#child-ns-mode)
  when it is created, and a namespace that exists when `vsock` is loaded
  is `global`. Before Linux 7.0 there is no mode: the command's VM sockets
  reach the hypervisor host from a VM, and the machine's VMs and VM-socket
  listeners from a host, and the command can act as a VM through
  `/dev/vhost-vsock`, which systemd's udev rules make mode 0666. The start
  line says so and the report has `vsock: "not_confined"`;
  `--hide /dev/vhost-vsock` closes the last path only. Where P could not
  load `vsock` (`vsock: "unavailable"`), something that loads it while
  the command runs leaves the sandbox `global`: root, or the command
  opening `/dev/vhost-vsock` where only the transports' `net-pf-40`
  aliases are blocked (`vhost_vsock` needs `vsock` and loads it). The same
  holds when root unloads `vsock` during a run and it is loaded again;
- a `socket()` call for a family whose module is not loaded makes the
  kernel load the module, also when the command makes it; the module stays
  loaded. playpen itself loads `vsock` this way, once, where it is not
  loaded (section 5, step 3), and with it the transports its `net-pf-40`
  alias names and what they need (on 7.2.8: `vsock_loopback`,
  `vmw_vsock_virtio_transport_common`, `vmw_vsock_vmci_transport` and
  `vmw_vmci`);
- kernel exploits; bugs in nftables, pasta or Landlock;
- a crashing command's memory reaching a coredump socket. Where
  `core_pattern` starts with `@` or `@@`, the kernel connects to that
  socket and streams the core whatever the sandbox's core-file limit is,
  and Landlock does not apply to the connection. The start line says so,
  and the `crash-core-store` qualify scenario is `unsupported` there. A
  file name or a pipe (`|`) is covered (section 5, step 4). A change to
  `core_pattern` during a run is not noticed;
- processes started outside playpen;
- what the daemon behind an exposed socket (`--expose`, `--display`) does
  for the command, including handing it descriptors;
- with `--without-landlock`: host sockets outside `/run`, `/tmp`,
  `/var/tmp` and the runtime directory, or created after the start;
- host processes that act on files the command writes (sync clients,
  spoolers, named pipes), and network file systems;
- an approved destination that forwards traffic further;
- volume, content and covert channels within approved flows;
- the `--report` file: inside it is `/dev/null`, so the command cannot
  change it or replace it at its path. It can move a directory above the
  file and put a forged report at the path; playpen finds that at the end,
  writes the real report there again, warns and exits 1 instead of 0
  (section 4.1). A playpen that is killed before it writes the report
  leaves the empty file, or what the command put at the path, so the
  report counts only together with playpen's own exit status. A report
  to a pipe or a terminal is neither hidden nor checked;
- the capture file (`--capture`) holds what the command sent, credentials
  sent in clear included. It is mode 0600 and is `/dev/null` inside the
  sandbox, but every other process of the caller can read it. The capture
  is what pasta saw on its side of the interface; playpen checks its
  header, size and digest, not its packets;
- supplementary groups of the caller still apply to file access inside;
- the record of contacted destinations (`--report-contacts`) holds 1024
  destinations per address family, counts flow starts and not volume, and
  has the same snapshot limits as the drop lists below. It shows what one
  run did: a destination this run did not use can be needed by a later
  run;
- per-destination drop lists hold 1024 destinations per address family,
  and per-address drop lists 1024 addresses (with protocol) per family.
  Each keeps the first ones the command sent to: a command that sends to
  more than 1024 addresses of a family before it sends to the one that
  matters hides that one from both lists, and `addresses_unlisted` then
  counts its packets. A port sweep of one address uses one per-address
  entry. Use `--on-drop` when the first refused packet must be the one on
  record. `destinations_truncated` and `addresses_truncated` are true when
  a list is incomplete or its consistency cannot be established. A non-null `dropped.packets` is the
  total counter observed in the dump; null means the snapshot was unavailable.
  The nft JSON dump does not establish an atomic snapshot of the total and
  individual set counters under concurrent traffic, so matching values alone
  do not guarantee an exact breakdown at one instant. The netfilter
  [internals documentation](https://wiki.nftables.org/wiki-nftables/index.php/Portal%3ADeveloperDocs/nftables_internals)
  describes getters as non-batched and dumps as potentially resumed across
  messages; its atomic generation guarantee concerns ruleset updates. It
  does not specify an atomic cross-counter snapshot or a version range for
  one, so no supported nft version is claimed to provide that guarantee;
- drops reported while the command runs (`denied`, `--live-drops`) come
  from readings every 2 seconds, not from each packet: a destination is
  reported up to about 2 seconds after its first packet, one first dropped
  in the last interval before the command ends can have no record, and an
  address beyond the 1024 of its family's per-address set has none. The report's
  `dropped` is the complete record;
- a packet to another host is counted only if it has a route to the
  output chain. playpen gives every address family one (section 5); when
  it cannot, the start says so in a NOTE, the report has `uncounted`, and
  `--fail-on-drop` says `unknown`. Without the kernel's `dummy` driver,
  `--no-network` runs are in that case;
- `--on-drop` trips on refused IP packets only. A refused Unix socket, a
  lookup the stub answers "no such name", a non-IP socket family and the
  IPv6 reports the output chain drops uncounted do not trip it. What the
  command sent to approved destinations before its first refused packet
  has left. With `stop`, the command can run up to about 5 seconds after
  the packet (one reading interval and the grace), with egress closed. A
  packet sent at the same moment as the tripping one, from another CPU,
  can also be dropped and listed in `egress_cut.tripped_by`. After the
  trip the report does not say where the refused packets went, only how
  many there were;
- an approval of this host's own address, on the interface pasta copies
  into the sandbox, does not reach the host: inside, that address is the
  sandbox's. playpen prints a NOTE at the start when a rule approves such
  an address on its own. A local service has to listen on an address the
  sandbox does not have (DESIGN.md, "The host's own addresses");
- playpen does not run inside playpen: Landlock refuses the inner one's
  mounts. The inner playpen stops with `cannot make mounts private: EPERM:
  Operation not permitted; playpen cannot run inside playpen, or inside
  another sandbox that locks its mounts; nothing was run`;
- when the command shares its caller's terminal process group, a signal
  sent to playpen and to its witness process, and not to the sandbox's
  init, does not reach the command: one sent by PID, or by name within
  playpen's process group, session or terminal (`pkill -g`, `-s` or `-t`
  with `playpen`) (section 5);
- in an attached run, a process group the command itself makes (for
  example `timeout` without `--foreground` makes one) is orphaned from the
  start, because the sandbox's init is not in the caller's session: a read
  from the terminal in that group's background fails with EIO instead of
  stopping, and SIGTSTP, SIGTTIN and SIGTTOU with their default action do
  nothing there (section 4.1);
- When SIGSTOP reaches playpen itself, its deadline and pass checks pause.
  The sandbox init begins freezing the command when it observes 5 seconds
  of silence (section 4.1). The ruleset's time rule does not pause: from
  the end second on, only loopback works. A revocation is not seen while
  playpen is stopped;
- the time rule reads the wall clock. Setting the clock back delays it by
  as much (the supervisor's monotonic deadline still stops the command and
  adds the cut); setting it forward closes egress early. Because nftables
  takes whole seconds, egress closes up to 1 second before an end time
  that is not a whole second;
- the command can open the caller's other terminals (`/dev/pts/N`);
- with `--pass`: a revocation or edit takes effect when a scheduled re-read observes it
  (normally every 2 seconds); traffic until then is still allowed. From
  that re-read on, the cut refuses all but loopback before the notice and
  during the grace. A process that can write the pass's directory can
  restore the pass between two re-reads: any process outside playpen, and
  the command itself only with `--pass-dir-writable` after an edit has
  replaced the pass's file (it is `/dev/null` inside only until then;
  playpen prints a NOTE at the start, section 4.1). Without the option,
  the directory is hidden or read-only inside, and a pass in or above the
  working directory, or inside an `--expose` path, is refused. When the
  directory is read-only, the command can read the pass after such an edit,
  and every other file in that directory. The read-only bind does not keep
  `nosymfollow`. Another mount of the same file system that shows the
  directory at a second path (a bind mount made on the host) is not made
  read-only, by playpen or by `--hide`. A directory of the
  pass that is moved away and back between two re-reads is not seen.
  Ceilings are not enforced by playpen.

DESIGN.md has the full list with the reasons.

## 9. Not yet built (planned)

ICMP echo approval is deferred. The CLI and the pinned Hallpass format
represent TCP and UDP destinations with port ranges. Echo would need an
explicit operation in both formats. A future approval would cover outbound
echo requests to one literal IPv4 or IPv6 destination and corresponding
replies. Other message types and existing rules for neighbour discovery and
related errors keep their own semantics. Denied requests must still be counted.
Before enabling it, use namespace-local fixtures to demonstrate both families,
a permitted reply, denial of an unlisted peer, and unchanged behavior for a
pass without an echo grant.
