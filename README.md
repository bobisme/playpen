# playpen

![PLAYPEN — A firewall for a single command. A faceless, cloaked figure kneels on flagstones to complete a circle of salt.](docs/images/playpen-cover.webp)

playpen runs a command and its children with a firewall that restricts
outbound IP traffic to the addresses, ports and protocols you approve.
It works without root on Linux and reports packets the firewall drops.

It is a guard for tools that do not police themselves. If an HTTP client follows a redirect,
the new connection must also match the allow list. The command keeps its own
loopback. An approved server can forward traffic, so choose destinations you trust.

A [Hallpass](https://github.com/bobisme/hallpass) file records the
owner, approved destinations and time window. playpen loads those
destinations into the firewall at startup. From the end of the window the
firewall itself refuses all traffic but loopback, whatever playpen does.
playpen checks the pass every 2 seconds. When it detects revocation it
closes egress in the firewall the same way, then shuts the command down.
Until revocation is detected, the command can still reach approved
destinations. See [how a pass-backed run ends](#how-a-pass-backed-run-ends)
for the timing, including what happens if playpen itself is paused.
For a quick run, supply destinations directly with `--allow`.

- [docs/spec.md](docs/spec.md): what playpen does, exactly: every command,
  option, exit code and report field. Start here.
- [docs/DESIGN.md](docs/DESIGN.md): why it is built this way, and the leaks
  considered and how each is closed or not.

## Recipes

Allow a package registry or a forge by name. Build playpen first (next
section). There is no DNS inside the sandbox, so each name needs the
addresses it has now: `playpen resolve` looks the names up on the host,
outside the sandbox, and prints the `--allow` and `--host` lines. It sends
nothing to those addresses and changes nothing. `--ipv4` keeps the output
short. `set -f` stops the shell from reading `[` and `]` in an IPv6 line
as a file name pattern.

Addresses change. A CDN or a forge moves its names between addresses, so
a literal line that works today can fail next month. Run `playpen resolve`
again, and check that the addresses belong to the service before you
approve them: it trusts this host's resolver.

Each recipe below was run as written on 2026-11-26 (UTC), with both the
`resolve` form and the literal fallback, and installed one package or
cloned one small public repository. The fallbacks show one address of the
many that `resolve` prints; the addresses are the ones of that day.
Run from a directory the command can write.

PyPI (pip):

```sh
playpen run $(playpen resolve --ipv4 pypi.org files.pythonhosted.org) \
  -- python3 -m pip download --no-cache-dir --no-deps six==1.16.0 -d out
# the literal form
playpen run --allow 151.101.0.223:443/tcp \
  --host pypi.org=151.101.0.223 --host files.pythonhosted.org=151.101.0.223 \
  -- python3 -m pip download --no-cache-dir --no-deps six==1.16.0 -d out
```

npm. `--cache ./cache` keeps npm's cache in the working directory:

```sh
playpen run $(playpen resolve --ipv4 registry.npmjs.org) \
  -- npm install --cache ./cache --no-audit --no-fund is-odd
# the literal form
playpen run --allow 104.16.0.34:443/tcp --host registry.npmjs.org=104.16.0.34 \
  -- npm install --cache ./cache --no-audit --no-fund is-odd
```

GitHub (read-only clone of a public repository):

```sh
playpen run $(playpen resolve --ipv4 github.com) \
  -- git clone --depth 1 https://github.com/octocat/Hello-World.git
# the literal form
playpen run --allow 140.82.112.3:443/tcp --host github.com=140.82.112.3 \
  -- git clone --depth 1 https://github.com/octocat/Hello-World.git
```

crates.io (cargo, from a directory with a `Cargo.toml`; `CARGO_HOME` keeps
the registry cache in the working directory):

```sh
CARGO_HOME=$PWD/cargo-home \
playpen run $(playpen resolve --ipv4 index.crates.io static.crates.io) -- cargo fetch
# the literal form
CARGO_HOME=$PWD/cargo-home \
playpen run --allow 151.101.2.137:443/tcp \
  --host index.crates.io=151.101.2.137 --host static.crates.io=151.101.2.137 \
  -- cargo fetch
```

`playpen resolve NAME... [--port PORT] [--ipv4]` prints one `--allow
ADDR:PORT/tcp` line for each address and one `--host NAME=ADDR` line for
each name and address, on stdout, and a caution on stderr. A name that
gives no address that can be approved is listed on stderr and the exit
status is 1. With `--format json` it prints `allow`, `hosts` and
`unresolved`.
## Two-minute example

```console
$ git clone https://github.com/bobisme/playpen.git
$ cd playpen
$ cargo build --release --locked
$ export PATH="$PWD/target/release:$PATH"
$ playpen doctor --mode offline --format json | jq -r .capability.status
available
$ playpen run --no-network --format json -- printf 'hello\n' | jq '{outcome, exit_code}'
```

The command's `hello` and playpen's diagnostics go to stderr. The pipe receives
one JSON report with `outcome: "ran"` and `exit_code: 0`.
This example needs no network destination, pass file or pasta. For a run with
outbound access, check `playpen doctor --mode egress` first.

### Run under a Hallpass approval

Use a current pass from the owner. For example, if the pass approves
`192.0.2.10:443/tcp` with `hostname = "app.example.test"`, the invocation
below gives curl that name for that address. Substitute the pass from your
own engagement.

```sh
playpen run --pass ~/passes/engagement.pass.toml --pass-hosts \
  -- curl -sS https://app.example.test/
```

Keep the pass in a directory of its own, outside the directory the command
works in, as above. Inside the sandbox the pass, and its `.ledger`, are
`/dev/null`. But most editors and `sed -i` save a new file, and the new
file is visible inside. A command that could write the pass's directory
could then read it and put back an unrevoked pass before playpen's next
check. So playpen keeps the command from changing that directory:

- a directory that holds only the pass (and its `.ledger`, and the
  `--report` and `--capture` files if they are there) is hidden: the
  command sees it empty;
- a directory that holds other files too is read-only for the command: it
  can read them, and the pass after an edit, but cannot create, rename or
  remove anything there;
- a directory you hid with `--hide` stays as it is;
- a pass in the working directory, in a directory above it, or inside an
  `--expose` path is refused (exit 2, "nothing was run"), with a message
  that says how to fix it. `--pass-dir-writable` runs anyway, with a NOTE
  about the risk.

The start line says which it is (`pass directory: ...`), and the report
has it as `pass.directory`. A tool that reads the pass, such as `hallpass
permits` or `hallpass spend`, must run outside the sandbox, or use
`--pass-broker` (below).

playpen reads the pass through the directory it opened at start. The
command cannot rename or remove that directory or any directory above it.
If the directory is moved on the host while the command runs, playpen
stops the run as for a revocation, and says where the directory is now.

playpen refuses to start (exit 2, "nothing was run") when the pass is
invalid, unreadable, a symbolic link, writable by others, not yet valid,
expired or revoked. `--only LABEL` narrows the pass to some destinations;
`--until` can end the run earlier than the window, never later. The pass's
host names are never resolved for you. `--pass-hosts` writes the `hostname`
of each selected single-address destination, with that address, into the
sandbox's `/etc/hosts`; it looks nothing up and grants nothing. Map any
other name to an address of the pass with `--host NAME=ADDR`.

To check a pass you wrote by hand, run `playpen rules --pass FILE`: it prints
each problem on its own line, or the ruleset when the pass is valid.

Pass restrictions on destination names and application ceilings need a separate
application-level enforcer. playpen prints a NOTE at the start (and on
`playpen rules --pass`) for each such term in the pass. Use `--require-enforced` to refuse a pass with
such applicable terms when playpen must enforce every restriction itself.
The refusal names the destination labels and the ceilings.

### Spend from the pass's ceilings inside the sandbox

A tool that counts its own units (calls, requests) can spend them from the
pass through playpen:

```sh
playpen version --format json   # check "pass-broker-v1" and "hallpass_revision"
playpen run --pass ~/passes/engagement.pass.toml --pass-broker -- ./engine
```

The command gets one Unix socket, with the path in `PLAYPEN_PASS_BROKER`.
It sends one JSON request per line and gets one JSON reply per line:

```text
> {"op":"referenced-spend","charges":[{"counter":"calls","n":1}],"caller_ref":"job-1","require_new_ref":true}
< {"op":"referenced-spend","command":"spend","result":"allowed","seq":2,"spent":3,"remaining":3,...}
```

playpen does the spend on the host, with hallpass, in the pass's ledger and
the hallpass witness (`$XDG_STATE_HOME/hallpass`). The command cannot
write the pass, the ledger, the witness or the state directory, and it
cannot name another pass. Nor can it move the state directory, or any
directory above it, to put a forged witness in its place. The operations are `hello`, `pass`, `watch`,
`block-spend`, `referenced-spend`, `spend-batch`, `receipt` and
`verified-ledger`; spend replies are those of `hallpass spend --format
json`. `watch` reports a revocation or an edit as it is found, and after
one, every spend is refused. A client must fail closed: when `version`
does not list `pass-broker-v1`, or names another `hallpass_revision`, it
must not run. docs/spec.md, "The pass broker", has the protocol.

### How a pass-backed run ends

If the owner sets `revoked = true`, playpen normally detects it at the
next pass check. The supervisor schedules checks 2 seconds apart (under
`--profile hostile-preview` a check may take 3 seconds more, see below). It
first closes egress in the firewall: from then on the firewall refuses every
packet that is not loopback, in both directions. Only then does it print
the notice, send the command `SIGTERM` and give it 3 seconds to exit before
killing the remaining sandbox. The same shutdown applies when the deadline
passes, the file disappears or becomes invalid, or a destination in use
changes. If egress cannot be closed within 2 seconds, playpen says so and
kills the command at once, without the 3 seconds. Nothing in the firewall
is widened during the run. Granting more destinations or extending the
deadline only affects future runs.

The ruleset also holds the end time itself (the run's `--until`, or the
pass's `valid_until`), rounded down to the second. From that second the
kernel refuses all traffic but loopback, even if the supervisor is stopped
or stuck. The rule reads the system's wall clock, as the supervisor's own
check does: setting the clock forward closes egress early, and setting it
back delays the rule (the supervisor's monotonic deadline still applies).
Packets refused after the end are counted on their own line in the
summary and in the report's `refused_after_end`. They are not unapproved
destinations and do not fail `--fail-on-drop`.

If the supervisor is stopped directly or gets stuck, it cannot check the
pass. After 5 seconds without a heartbeat, a watchdog inside the sandbox
starts freezing its processes. When the supervisor resumes, it checks the
deadline and re-reads the pass if due. A pass on a filesystem that stops
answering (a hung network mount) gets the supervisor stuck this way: the
processes stay frozen, and playpen does not exit, until the filesystem
answers.

`--profile hostile-preview` never freezes the guest. With `--pass`, it ends
the run instead: a pass that does not answer for 3 seconds, or playpen
stopped (Ctrl-Z too) for more than a few seconds, ends it, whether or not
the pass was revoked.
The kernel closes the guest's network by itself at most 7.1 seconds after
the start of the last check that found the pass good, also while playpen is
stopped or stuck. The one exception: someone who stops playpen's inner
supervisor process two or three times at exact moments, and playpen with
it, can delay that to up to 12.1 seconds with two stops and 14 with three.
A delay of more than 0.1 seconds from load counts as a stop here. The guest
can stop neither process. (The bounds come from arithmetic, in the spec, and
were measured in scripts, not by playpen's test suite.) If only the inner
supervisor is stopped and the pass stays good, the guest loses its network
within the same
7.1 seconds, but the VM runs on without one until that process continues,
when the run ends as failed, or until you stop playpen. A filesystem that
answers at once with old content is not noticed. A run that ends
while playpen is checking the pass waits for that check, and fails if the
check does not confirm the pass. That takes up to 3 seconds as a rule, and
never lasts longer than 9 seconds after the start of the last check that
found the pass good. The approval's end no longer counts by then.

Without `--pass` (with `--allow` alone), stopping playpen does not end or
pause a hostile run. Ctrl-Z stops only playpen itself: the guest goes on
running and keeps its network, and playpen answers no signal but `SIGKILL`
until it continues (`fg`). With `--until`, the kernel still closes the
network at that time, and the VM runs on without one until playpen
continues. Without `--until`, nothing closes it. So give such a run an
`--until`, and end it with Ctrl-C, not Ctrl-Z.

Time spent in system suspend counts toward the deadline. Poll intervals,
grace periods and watchdog actions depend on Linux scheduling the supervisor
and the sandbox init. A signal request and the final process exit can occur
at different times.

For a headless job (no controlling terminal), send signals to the playpen PID
or its process group. Playpen forwards them to the workload group. Redirecting
stdio alone does not make a terminal job headless.

At a terminal, the default preserves shell pipelines, `fg`/`bg` and
`/dev/tty`. Send signals to the playpen PID or to its process group; the
command gets one copy either way. `killall playpen` also delivers one copy.

### Run an interactive shell with single signal delivery

From a foreground terminal, run:

```sh
playpen run --no-network --private-tty -- bash -i
```

The shell gets its own controlling terminal for prompts and job control.
Send a forwarded signal such as SIGTERM or SIGUSR1 to the playpen PID or
its process group. Either way, the private terminal’s foreground job gets
one copy. Use this mode when playpen has exclusive use of terminal input.
A pipe or file can supply stdin while the command reads a password or
confirmation from `/dev/tty`. For a pipeline with another stage that reads
the keyboard, use the default terminal behavior.

### Run with a command-line allow list

```sh
playpen run --allow 192.0.2.10:443/tcp \
  --host app.example.test=192.0.2.10 \
  -- curl -sS https://app.example.test/
```

`--pass` and `--allow` cannot be combined: an `--allow` beside a pass would
add a destination the owner did not approve.

Just before the command starts, playpen prints the start line on stderr.
The first line is short. Each further clause group has its own line
starting `playpen:   `, so a log filtered by the `playpen:` prefix keeps
all of them:

```text
playpen: allowing only 192.0.2.10:443/tcp with no time limit; everything else is dropped
playpen:   no DNS, names app.example.test=192.0.2.10; lookups recorded
playpen:   host Unix sockets: none reachable
playpen:   VM sockets (AF_VSOCK): only the sandbox's own (VSOCK mode local)
```

`--allow` accepts a link-local address, because you typed it, and a pass
does not. When an allowed grant covers the cloud metadata address
169.254.169.254 or fd00:ec2::254 on a TCP port, playpen adds a NOTE line
that a command reaching it may read this machine's cloud credentials.
Playpen cannot run inside playpen, or inside another sandbox that locks its
mounts; it stops with "cannot make mounts private: EPERM".

The command also cannot reach daemons on the host through their Unix
sockets: a host daemon has the host's network (a session bus, a container
engine, an SSH or browser automation agent). The command's runtime
directory (`$XDG_RUNTIME_DIR`) is a fresh, empty, private one; `/tmp` is
the host's. Bring a socket back deliberately with `--expose`; graphical
programs need `--display`. Both are listed on the start line (`--hide` paths too) and in the
report. An exposed socket is as strong as the daemon behind it: the session
bus, systemd's private socket, `docker.sock`, `podman.sock` and containerd
let the command start programs on the host, outside the network filter. The
start line prints a NOTE for these, and for an exposed directory such as
`$XDG_RUNTIME_DIR` that holds them:

```console
$ playpen run --allow 192.0.2.10:22/tcp --expose "$SSH_AUTH_SOCK" \
              -- ssh admin@192.0.2.10
```

Upgrading from v0.1? The spec lists the [changes](docs/spec.md#changes-since-v01):
the runtime directory is empty, and the session bus, `ssh-agent`, syslog
and others are not reachable without `--expose`.

If the tool tries to go somewhere else, the connection fails at once
("No route to host" for TCP over IPv4, "Permission denied" for TCP over
IPv6, "Operation not permitted" for UDP), and
playpen says so loudly on exit:

```text
playpen: ************************************************************
playpen: WARNING: 3 packet(s) to UNAPPROVED destinations were dropped.
playpen: The command tried to reach places nobody approved:
playpen:   198.51.100.7 tcp port 80: 2 packet(s)
playpen:   198.51.100.7 udp port 53: 1 packet(s)
playpen: ************************************************************
```

The summary lists at most 20 lines. Past 20 destinations it has one line
per address and protocol, so a sweep of many ports of one address does
not hide another address:

```text
playpen:   203.0.113.5 udp, 1024 ports: 1024 packet(s)
playpen:   198.51.100.66 tcp, port not recorded: 1 packet(s)
playpen:   1 packet(s) have no port in the report: the per-port record is full for IPv4 (it keeps the first 1024 destinations of each family)
```

The firewall keeps the first 1024 destinations (address, protocol and
port) and the first 1024 addresses (address and protocol) of each address
family. The report's `dropped` has both lists, and says how many packets
are in neither and which records are full.

There is no DNS inside the sandbox. A stub on the sandbox's own loopback
(127.0.0.1 port 53) answers the names given with `--host`, says every
other name does not exist, and forwards nothing. A lookup of a name with no
mapping fails at once, and playpen lists the name on exit:

```text
playpen: The command looked up names that have no --host mapping:
playpen:   updates.example.com: 2 lookup(s)
playpen: Each was answered "no such name". If the command needs one, map it with --host NAME=ADDR (ADDR must be approved).
```

The private report has the same list in `lookups`; the shareable report
leaves it out. A name is shown lower-cased, with every byte in a label
other than a letter, digit, `-` or `_` escaped (`\027` for ESC); a name
longer than 253 bytes is cut and ends in `...`.

### Allow every public address on one port

There is no keyword for "any address". `0.0.0.0/0` and `::/0` are refused
because they include addresses that cannot be approved (0.0.0.0/8,
127.0.0.0/8, 224.0.0.0/4, ::, ::1, and the others in the spec). These lines
allow every public IPv4 address on TCP port 443: 1.0.0.0 to 223.255.255.255
except loopback (127.0.0.0/8) and the networks that are not on the internet,
which are the private networks (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16),
shared address space (100.64.0.0/10) and link-local addresses
(169.254.0.0/16, which holds the cloud metadata address). The last line adds
the IPv6 global unicast block 2000::/3:

```bash
allow=()
for net in 1.0.0.0/8 2.0.0.0/7 4.0.0.0/6 8.0.0.0/7 11.0.0.0/8 12.0.0.0/6 \
          16.0.0.0/4 32.0.0.0/3 64.0.0.0/3 96.0.0.0/6 100.0.0.0/10 \
          100.128.0.0/9 101.0.0.0/8 102.0.0.0/7 104.0.0.0/5 112.0.0.0/5 \
          120.0.0.0/6 124.0.0.0/7 126.0.0.0/8 128.0.0.0/3 160.0.0.0/5 \
          168.0.0.0/8 169.0.0.0/9 169.128.0.0/10 169.192.0.0/11 \
          169.224.0.0/12 169.240.0.0/13 169.248.0.0/14 169.252.0.0/15 \
          169.255.0.0/16 170.0.0.0/7 172.0.0.0/12 172.32.0.0/11 \
          172.64.0.0/10 172.128.0.0/9 173.0.0.0/8 174.0.0.0/7 176.0.0.0/4 \
          192.0.0.0/9 192.128.0.0/11 192.160.0.0/13 192.169.0.0/16 \
          192.170.0.0/15 192.172.0.0/14 192.176.0.0/12 192.192.0.0/10 \
          193.0.0.0/8 194.0.0.0/7 196.0.0.0/6 200.0.0.0/5 208.0.0.0/4; do
  allow+=(--allow "$net:443/tcp")
done
allow+=(--allow '[2000::/3]:443/tcp')
playpen run "${allow[@]}" -- curl -sS https://example.com/
```

The start line and the report list each of these grants. This is not a
narrow approval: a command that can reach every public address can send
data anywhere on that port. To reach a private network as well, add its own
`--allow` line. In an IPv6 grant the prefix goes inside the brackets:
`[2000::/3]:443/tcp`, not `[2000::]/3:443/tcp`; the second form is refused
with that hint. A test reads these lines from this file and checks that they
cover exactly the set above and do not overlap.

To see the firewall rules without running anything:

```console
$ playpen rules --pass engagement.pass.toml
$ playpen rules --allow 192.0.2.10:443/tcp --allow '[2001:db8::10]:443/tcp'
```

For scripts, `run --format json` writes the final report to stdout and sends
workload output to stderr. Give `--report FILE` to keep workload stdout in
a pipeline and save the JSON report, including refusals. The report's
`outcome` field tells a command
that exited with status 2 (`"ran"`, `exit_code: 2`) apart from playpen
refusing to start it (`"refused"`).

### Discover the CLI from an agent

```sh
playpen help --format json | jq -r '.commands[].name'
playpen help run --format json | jq '{usage, examples, workflow}'
playpen qualify --list --format json | jq -r '.scenarios[].id'
```

Every public command accepts `--format text|pretty|json` before or after the
command name. Use `--json` as a shorthand for `--format json`. An explicit
flag overrides `FORMAT`. By default a terminal gets pretty output and a pipe
gets text. JSON results are objects with an `advice`
array. Invalid CLI syntax in JSON mode produces a structured error on stderr.
Pass the workload and its flags after `--`.

### Review a command before launch

```sh
playpen plan --no-network -- printf hello
digest=$(playpen plan --format json --no-network -- printf hello | jq -er .digest)
playpen run --expect-plan "$digest" --no-network -- printf hello
```

The digest is the SHA-256 of the plan that `playpen plan --format json`
prints. It binds exactly the fields of that `plan` object:

- the command's arguments, byte for byte, and the working directory;
- the grants (in canonical order), the `--host` entries, `--until`, and
  the pass's id, file, digest, labels and recheck interval when a pass is
  used (so the pass bytes);
- `--no-network`, `--hide`, `--expose`, `--display`, `--without-landlock`,
  `--new-session`, `--fail-on-drop`, `--require-enforced`;
- when given, `--private-tty`, `--pass-hosts`, `--capture` (the path),
  `--live-drops`, `--report-contacts`, `--report-grant-use`, `--on-drop`
  and `--pass-dir-writable`.
- under `--profile native`, a `native` object, and the plan is
  `playpen.plan.v2`: the identity choice, the `--ro` paths and the files
  shown as readable copies, the workspace and its write bound, the
  ceilings, and each `--env` name with whether its value is the caller's
  or given. Default-profile plans stay `playpen.plan.v1` with the same
  digests, and neither version's digest starts a run of the other profile.

It does not bind:

- the environment the command inherits: `FOO=bar playpen plan ...` gives
  the same digest. That includes `PATH`, `LD_PRELOAD`, `HTTP_PROXY`,
  `HTTPS_PROXY`, `ALL_PROXY` and `NO_PROXY`;
- the values of `--env`, which neither `plan` nor a refusal prints, the
  subordinate ID a native run takes, and the device and inode numbers of
  native grants;
- the program the first argument names: it is not resolved to a path, so
  a different `PATH` can run a different program, and the contents of
  that program and of every file the command reads are not hashed;
- `--report` and `--shareable-report` (where the report goes and how it
  is redacted), `--format`, and `--expect-plan` itself;
- the host: helper availability, namespace setup and the firewall are
  checked at launch, and later edits to a pass.

The firewall does not depend on those unbound inputs. A proxy variable can
only point the command at an address the grants already allow, and a
different program still meets the same grants. So playpen does not bind the
resolved path or the proxy variables. Doing so would need an opt-in option,
to keep existing digests valid, and a digest of a path says nothing about
what the program does. If you need the program fixed, give the command as
an absolute path and check its hash yourself. If the digest differs, `run` prints the
current plan's fields. It cannot say which one differs, because only the
digest was reviewed.

### Check dropped traffic in CI

For CI, fail a successful command if it tried to reach a host nobody
approved:

```sh
out=$(mktemp -d)
playpen run --allow 192.0.2.1:443/tcp --fail-on-drop --report "$out/report.json" -- ./check
playpen run --no-network --fail-on-drop --report report.json -- ./build
```

The firewall counts each packet the command sends to another host that no
grant allows, over IPv4 and IPv6. This holds with `--no-network` too, and
for an address family this host has no default route for: playpen gives
the sandbox a route for every family, so the packet reaches the firewall
(DESIGN.md, "A route for every packet"). These are not counted: traffic on
the sandbox's loopback, lookups the DNS stub answered (the summary lists
the names that have no `--host` mapping), host Unix sockets, and the
kernel's own IPv6 multicast listener reports and router solicitations.

An incomplete count also fails the assertion, as `unknown`: the counters
could not be read (`dropped_error`), or playpen could not give an address
family a route (`uncounted`; a NOTE at the start says so). The report
keeps the child status separately from playpen's exit status.

Inside the sandbox the report path is `/dev/null`, so the command cannot
change or replace the report. Keep the report outside the directory the
command works in, as above: a build that writes, renames or removes a file
at that path would get `/dev/null` or an error (`EBUSY`) there. If the
command moves a directory above the report and puts another file at its
path, playpen finds that at the end, writes the real report there again,
says so on stderr and exits 1 instead of 0. A playpen that is killed
(SIGKILL) writes no report and leaves the file empty, so check playpen's
exit status too: an empty report means playpen did not finish.

### Keep API tokens out of the command
The command inherits playpen's whole environment, including API tokens. A
token in the environment can reach every destination you allow, so clear
what the command does not need. playpen has no option for this. Put `env`
in front of the command: `playpen run ... -- env -i PATH="$PATH" HOME="$HOME"
cmd` starts it with only those two variables, and `-- env -u NAME cmd`
removes one.

### Learn of a refused destination while the command runs

The summary at the end lists every dropped destination. A long command
that hangs on a refused connection can tell you sooner:

```sh
playpen run --allow 192.0.2.10:443/tcp --live-drops --events-fd 3 -- ./scan 3> >(jq -c .)
```

`--events-fd` takes a pipe, not a regular file. To write the records to a file, use `3> >(cat > events.jsonl)`.

While the command runs, playpen reads the drop counter every 2 seconds.
With `--events-fd`, each new dropped destination gets one `denied` record
(`address`, `protocol`, `port`, `packets`, `record`) within about 2 seconds of its
first packet. When the per-port record of a family is full, a new address
gets a record with `port` null and `record` `"address"`. With `--live-drops`, stderr also gets a line for each of the
first 8, and after that for each of the first 8 addresses not seen before,
so a sweep of one address's ports does not hide another address:

```text
playpen: dropped: 198.51.100.7 tcp port 80 (not approved)
```

Without `--live-drops` stderr is as before, on a terminal too. A
destination first dropped in the last 2 seconds of the run can get no
record or line. Packets refused after the end of the approval are counted
apart (`refused_after_end`) and get none. The summary and the report's
`dropped` are read at the end and are the complete list.

### Close all egress at the first refused packet

By default a refused packet fails only its own connection, and the
command can still reach every approved destination. When the first
refused packet means the command is not doing what was reviewed, close
everything at that packet:

```sh
playpen run --allow 192.0.2.10:443/tcp --on-drop stop --report run.json -- ./scan
```

With `--on-drop cut` or `--on-drop stop`, the firewall itself closes all
egress at the first packet it drops. From the next packet on it refuses
everything but loopback, in both directions, approved destinations too,
until the run ends. Nothing polls for this. The packet that trips it is
dropped without an ICMP error, so UDP still gets "Operation not
permitted", but a TCP connect to the unapproved destination waits for
its own timeout instead of failing at once.

With `cut` the command runs on and sees its connections fail, and
playpen exits with the command's status. With `stop` playpen also stops
the command, as at the end time: it learns of the trip within about 2
seconds (it reads the drop counter every 2 seconds), sends `SIGTERM`,
and kills the command 3 seconds later. A `stop` run whose cut tripped
never exits 0: if the command exits 0 (from a `SIGTERM` handler, say),
playpen exits 1. Either way playpen names the destination while the
command runs:

```text
playpen: a packet to an unapproved destination was dropped: 198.51.100.7 udp port 53 (--on-drop stop); the firewall now refuses all traffic but loopback; sending SIGTERM to the command (SIGKILL in 3 s)
```

`stop` acts on what that reading finds, so it never goes on blind. If
the counters can no longer be read while the command runs (an `nft`
listing that `SIGKILL` cannot end, stuck in the kernel, after which
playpen starts no other), playpen stops the command as at a drop. It
says so at that moment, the report's `stop_reason` says why, and the run
never exits 0 (143 when the `SIGTERM` ends the command, 1 if the command
exits 0):

```text
playpen: the drop counters can no longer be read (an nft listing of the drop counters was left running, and no other is started): --on-drop stop cannot see a drop, so the command is stopped
```

With `cut`, or `--live-drops` alone, the command runs on and playpen
says, at that moment, that dropped destinations are no longer reported
while it runs. The firewall still closes egress at a drop by itself.

The report gets `on_drop`, `stopped_by_drop` and `egress_cut`: the
destinations that tripped it (`tripped_by`) and the packets refused after
that (`refused`, not counted as dropped). With `stop` it also has the
`stop_reason`. The option is on the start line, in the plan and in its
digest; a run without it has none of these. A refused Unix socket or a
lookup of a name without a `--host` mapping does not trip it.

The option is off by default because ordinary programs trip it with no
attack at all:

- multicast name lookups: mDNS (224.0.0.251 or ff02::fb, port 5353) and
  LLMNR (224.0.0.252 or ff02::1:3, port 5355);
- a client that sends to its own DNS server (8.8.8.8 port 53, say)
  instead of the sandbox's stub;
- a cloud SDK that probes the metadata address 169.254.169.254;
- a client that tries the other address family first, such as IPv6 for a
  service approved only over IPv4.

Run the command once without the option and read the summary. If its
list of dropped destinations is empty, the same run will not trip it.

### Keep a record of what was sent

`--capture FILE` writes a pcap of every packet that crossed the sandbox's
outside interface: the approved traffic, its replies, and address
resolution with pasta. A packet the firewall refuses never reaches that
interface, so it is not in the file; the report counts it instead.

```sh
playpen run --pass ~/passes/engagement.pass.toml --capture run.pcap --report run.json -- ./scan
sha256sum run.pcap   # the same digest as .capture.sha256 in run.json
```

The report gives the file's size and SHA-256. Every report of a run that
started also has `started_at` and `ended_at`, so the capture, the report
and the pass window line up.

**The capture holds payloads**, including passwords, tokens and cookies the
command sent in clear. Treat it like the pass. playpen creates it as a new
file with mode 0600. It refuses a name that exists, a symbolic link, and a
directory that its group or others can write to (a sticky directory such
as `/tmp` is accepted). The command cannot open the file while it runs.

### Narrow a wide approval

`--report-contacts` records each address, protocol and port that the
command opened a flow to through a grant. `playpen suggest` reads that
report and prints one exact `--allow` for each, with the `--host` entries
that point at them:

```console
$ playpen run --allow 198.51.100.0/24:9550-9560/tcp --report-contacts \
              --report wide.json -- ./client
$ playpen suggest wide.json
--allow 198.51.100.7:9557/tcp
--allow 198.51.100.7:9558/tcp
--host app.example.test=198.51.100.7
playpen: caution: this is what one run contacted. One quiet run does not show that a later run needs less.
$ playpen run $(playpen suggest wide.json) -- ./client
```

The options go to stdout and the caution goes to stderr. The record also
says whether each destination answered. A destination that sent nothing
back (a host that is down, a connection that timed out) or only a TCP
reset (nothing listens) is still printed, and stderr names it:

```text
playpen: 2 of the destinations above got no usable answer, so the command may not have used them; they are still listed:
playpen:   198.51.100.9:8080/tcp: no reply
playpen:   198.51.100.7:9559/tcp: refused with a TCP reset
```

Look at these first when you narrow the list. A UDP port that refused
with an ICMP error counts as no reply. `suggest` never
prints a destination that the run's own grants did not admit. It refuses a
record that is truncated or unavailable, and a report whose `outcome` is
not `ran`. A
set holds 1024 destinations of each address family. Each destination's
`packets` counts flow starts, not volume. Review the list before you use
it: a later run can need a destination that this run did not use. The
record is only in the private report. With `--on-drop` as well, the
record ends at the first refused packet, because nothing leaves after
it.

### Run an HTTP client offline

Save one response in a fixture file, then run a client against it:

```sh
printf '%s\n' '{"method":"GET","path":"/items","status":200,"body":"[]"}' > items.json
playpen run --no-network --fixture items.json -- sh -c 'curl -qsS --noproxy "*" "$PLAYPEN_FIXTURE_URL/items"'
```

The client prints `[]`. Each run has a private listener and an ephemeral port.

### Reach a test service on this machine

The sandbox gets this host's network address, so a service listening on
that address is not reachable from inside: the connection stays in the
sandbox, and playpen prints a NOTE that says so. Give the service an
address the sandbox does not have. Without privileges, build a throwaway
host and run both in it:

```sh
unshare --user --map-root-user --net sh -c '
  ip link set lo up
  ip link add host0 type dummy && ip addr add 192.0.2.10/24 dev host0
  ip addr add 2001:db8:1::10/64 dev host0 nodad
  ip link set host0 up && ip route add default via 192.0.2.1
  ip -6 route add default via 2001:db8:1::1 dev host0
  ip link add svc0 type dummy && ip addr add 198.51.100.7/32 dev svc0
  ip addr add 2001:db8:2::7/128 dev svc0 nodad
  ip link set svc0 up
  my-test-service --listen 198.51.100.7:8080 &
  my-test-service --listen "[2001:db8:2::7]:8080" &
  sleep 1
  unshare --user --map-user='"$(id -u)"' --map-group='"$(id -g)"' \
    playpen run --allow 198.51.100.7:8080/tcp --allow "[2001:db8:2::7]:8080/tcp" -- \
    my-client http://198.51.100.7:8080/ "http://[2001:db8:2::7]:8080/"
'
```

Nothing leaves the machine: a dummy interface discards what is sent to it.
host0 needs its own IPv6 address and route: pasta gives the sandbox an IPv6
address taken from the host, and without them it takes svc0's, so the service
would be the sandbox's own.
Do not run playpen inside `playpen run`; the inner one cannot start.

### Confine a build to its own copy of the tree

`--profile native` confines the command on the host as well as on the
network. By default it runs as an ID from your subordinate range, not as
you (`--identity caller` runs it as you, with the rest of the profile, on
a host where the separate ID is not available), in a private root: the host's `/usr` read-only, its own `/etc`, `/dev`, `/tmp`
and an empty home, and nothing else of your files unless you grant it.
Landlock, a system call filter, and memory and task ceilings from a
cgroup your user manager delegates also apply. `--workspace-copy DIR`
gives it a copy of DIR to work in; your DIR is only read, and the copy and
every change are discarded when the run ends. Its changes are held in
memory, on a tmpfs bounded by `--write-max` (default: the `--memory-max`
ceiling) and one inode per 4 KiB of it; past the bound, writes fail with
"no space left on device". Renaming a directory that came from DIR with
`rename(2)` fails with `EXDEV`; `mv` copies instead:

```sh
playpen run --profile native --workspace-copy . --no-network \
  --ro ~/.cargo/registry --ro ~/.cargo/git --ro ~/.rustup -- cargo test --offline
```

`--workspace-overlay DIR` gives it an overlay instead, over a reflink
import of DIR that shares DIR's file data, so a large tree costs a walk of
its names rather than a copy of its bytes. It needs DIR and the cache
directory on one btrfs or xfs filesystem and, with the subordinate ID,
Linux 7.3 or later; elsewhere it is refused and names `--workspace-copy`.
Its changes are bounded and held the same way.

`--ro PATH` shows a toolchain or cache read-only at its host path. A
hard link in it to a file outside it is readable, as part of the grant,
and never writable. A symbolic link in it to a path outside every grant
leads to nothing of the host's. A file in `--workspace-copy`'s DIR that
is a hard link to a file outside DIR is copied, not linked. See
[Requirements](#requirements) for what the host needs; `playpen doctor`
checks the separate ID in its `native:` rows. The report's
`native` object says which layers the run had, as playpen set them up; it
is not an outside check of what the command did. After a run that was
killed, `playpen cleanup` removes the copy it left.

Know these before a first run:

- The private `/etc` holds only `passwd`, `group` and the resolver files
  playpen writes, and, on a host with `/etc/alternatives` (Debian,
  Ubuntu), the links in it with the same targets, so `awk`, `cc` and the
  other programs reached through them run. Nothing else of the host's
  `/etc` is there unless you grant it.
- The private `/etc` has no CA certificates. A TLS client that reads the
  host's trust store, such as `curl`, fails (`curl` exited 77), and
  playpen does not say why. Grant the store read-only: on Arch,
  `--ro /etc/ssl --ro /etc/ca-certificates` let `curl` fetch an `https://`
  URL with nothing dropped. Other distributions' layouts were not tried.
- A service on this host's own address (its LAN address, for example)
  cannot be reached, even when approved: the sandbox has the host's
  addresses, and playpen says so in a NOTE. See [Reach a test service on
  this machine](#reach-a-test-service-on-this-machine).
- The memory ceiling is 8G unless you set `--memory-max`. The Rust
  workspace test below peaked at 7.05 GB; a larger build needs a higher
  ceiling.
- `--workspace-copy` copies the whole tree, build outputs included.
  rust-analyzer on playpen's own tree waited 4.3 s for a copy of its
  `target/` (36,397 files, 7.28 GB). Remove the outputs first, or use
  `--workspace-overlay` where it works.

Where this profile was tested, and what it does not claim, is under
[Install](#install).

## Requirements

- Linux with unprivileged user namespaces enabled (the default on most
  distributions; `playpen doctor` checks). On distributions that restrict
  them with AppArmor (Ubuntu 24.04 and later, for example), an
  administrator must allow playpen with the profile under [Install](#install).
- Landlock ABI 9 or later, to refuse host Unix sockets. On older kernels
  `--without-landlock` runs with weaker, mount-only hiding.
- `nft` (nftables) and `pasta` (from the passt package). `--no-network`
  needs only `nft`, and the kernel's `dummy` interface driver
  (`CONFIG_DUMMY`) to count what the command sends to other hosts. Without
  the driver, the run says that the drop count is incomplete.
- Linux 7.0 or later to keep VM sockets (AF_VSOCK) inside the sandbox.
  On older kernels with VM sockets, the start line says that they are not
  confined.
- No root, no setuid helper, no subuid/subgid ranges (except for
  `--profile native`, below), no change to host settings, with one
  exception: where the `vsock` module is not loaded,
  playpen loads it before it builds the sandbox, by creating and closing
  one AF_VSOCK socket, as any program can. A network namespace that exists
  when the module is loaded cannot keep VM sockets in, and the command
  could load it itself from inside. The module stays loaded. playpen
  refuses to run as root.

`--profile native` needs, in addition:

- for its default, separate ID: a subordinate user and group range for
  you in `/etc/subuid` and `/etc/subgid`, the setuid `newuidmap` and
  `newgidmap` helpers (shadow-utils), and playpen started outside any
  user namespace that maps only one ID and without no_new_privs. Its
  `native:` rows in `playpen doctor` check the range, the namespace and
  that both helpers are installed, not that they can map an ID; a run
  whose mapping fails is refused and names the helper. The separate ID
  also needs your systemd user manager and its `/run/user/UID`, where
  each run locks the ID it takes, so that two runs never share one.
  `--identity caller` needs none of these;
- a systemd user manager that delegates the memory and pids controllers,
  for the ceilings. `--without-limits` drops only the ceilings: without a
  user manager, only `--identity caller --without-limits` runs. `playpen
  doctor` checks both in its `native: ID lock` and `native: user manager`
  rows;
- Landlock, for its file rules; there is no `--without-landlock` for this
  profile.

Build with a stable Rust toolchain: `cargo build --release`. Run the tests
with `cargo test`; they need the same requirements and send nothing to any
other host.

The tests in `tests/native.rs`, `tests/terminal.rs` and `tests/broker.rs`
run the `playpen` that cargo built. To run them against another
executable, such as an installed one, set `PLAYPEN_BIN` to its absolute
path: `PLAYPEN_BIN=/usr/local/bin/playpen cargo test --test native`.
Every process those tests start then runs that file. A `PLAYPEN_BIN` that
does not name an executable file fails the tests; they do not fall back
to cargo's. The file must be named `playpen`: some terminal tests find
its processes by that name. The workload test (`tests/acceptance.rs`) takes its
executable from `PLAYPEN_ACCEPTANCE_BIN`, also an absolute path, and prints
the playpen that ran and the bones revision it tested.

Rootless Podman workloads that require a nested mount setup or subordinate
UID/GID mappings are outside the supported configuration. Playpen runs the
command with no new privileges and applies Landlock by default. Use the
guarded offline invocation above to check ordinary command support.

### Check this host

Offline mode runs a real command in a sandbox with no network. The
sandbox has its loopback interface and `discard0`, which discards what is
sent to it and has both default routes. The check requires a TCP attempt
to an IPv4 address and a UDP attempt to an IPv6 address to be refused and
counted. It checks the command’s network privileges and verifies that a private Unix socket
connects while the host pathname and abstract sockets are unreachable.
It checks that a file can be renamed and hard-linked, and a directory
renamed, into another directory: package managers such as uv and bun need
that. Under Landlock, only a rename or link from outside into an
`--expose` directory fails (`EXDEV`).
It also checks that the command reads VSOCK mode `local` and cannot
connect to a VM-socket listener that doctor holds outside the sandbox
(the check passes, too, where the kernel has no VM sockets). Like every
run, doctor loads the `vsock` module where it is not loaded.
Egress mode also uses pasta and tests allowed and denied TCP, UDP and IPv6
destinations. It reports, for each address family, whether the sandbox has
this host's default route or one that playpen added because this host has
none. Both modes require user namespaces, nft and Landlock ABI 9 or later.

```console
$ playpen doctor --mode offline --format json | jq -r .capability.status
available
$ playpen doctor --mode egress --format json | jq -r .capability.status
available
```

A missing prerequisite produces `unavailable` and marks the affected probes
`untested`. A probe that ran and found unexpected behavior produces `failed`.
A machine without pasta can still demonstrate offline mode.

For CI, name the native scenarios the job requires. The command reports
every scenario and exits unsuccessfully if a required scenario could not
run or any scenario failed.

```sh
playpen qualify --require offline-command --require unix-socket-guard --format json
playpen qualify --source "$PWD" --require routed-peer --format json
```

Direct probes exercise the running Playpen binary. An explicit trusted
`--source` checkout enables named Cargo tests from the run, pass, sockets,
gateway and terminal suites. They use `--locked --offline`. Each result
identifies its evidence source, prerequisites and outcome. The `routed-peer`
scenario runs a Python fixture against the qualifying binary. It follows an
HTTP redirect with and without a grant for the second server, then sends UDP
to approved and denied ports over IPv4 and IPv6. The listeners record which
requests arrived, and playpen reports which packets it dropped.

| Tested Linux configuration | nftables | pasta | Landlock | Checks that ran |
| --- | --- | --- | --- | --- |
| Arch host, 7.2.8-arch1-2 | 1.1.7 | 2026_09_25.df90211 | ABI 10 | All 15 qualification scenarios, including private-terminal signal delivery and the native system call filter (2026-11-30) |
| Isolated Arch guest, 7.1.4-arch1-1 | 1.1.6 | 2026_07_28.f8df3f1 | ABI 9 | Egress doctor, offline command and routed-peer fixture |

The guest had no external network interface. Its test servers ran inside the
guest. See the [guest qualification record](docs/qualification-second-linux.md)
and the [qualification command reference](docs/spec.md#441-playpen-qualify).

## Install

There is no distribution package. On Ubuntu, install a release bundle; on
Arch, install the bundle or build a pinned revision from source. Steps
marked `sudo` need root once. `playpen doctor` then says what is missing.

### From a release bundle

A bundle is `playpen-VERSION-x86_64-linux-musl.tar.gz`. It holds the
binary (static, built for `x86_64-unknown-linux-musl`), the AppArmor profile
`apparmor/playpen`, the test-only AppArmor profile
`apparmor/playpen-qualify` and the script
`apparmor/qualify-with-test-profile.sh` that loads it only while a command
runs (see [Qualify on
Ubuntu](#qualify-on-ubuntu-the-test-only-profile)), `REVISION` (the commit
it was built from) and `SHA256SUMS`. Releases are published on the
[GitHub releases page](https://github.com/bobisme/playpen/releases);
`packaging/build-release.sh` also builds one from a clean checkout and
prints its digest. Get the tarball's
SHA-256 from a source you trust apart from the download. Then, in the
directory that holds the download, copy the tarball into a new directory
only you can write, check that copy and install from it. The commands
are joined with `&&`, so a failed check stops before anything is
extracted or installed:

```sh
d=$(mktemp -d) &&
  cp playpen-0.2.1-x86_64-linux-musl.tar.gz "$d/" &&
  cd "$d" &&
  echo 'SHA256  playpen-0.2.1-x86_64-linux-musl.tar.gz' | sha256sum -c &&
  tar -xzf playpen-0.2.1-x86_64-linux-musl.tar.gz &&
  cd playpen-0.2.1-x86_64-linux-musl &&
  sha256sum -c SHA256SUMS &&
  sudo install -m 0755 playpen /usr/local/bin/playpen
```

This installs the binary at `/usr/local/bin/playpen`, the path the
profile names, and leaves you in the bundle's directory. If only the
members of a group may run playpen (below), make the group first and put
its install line in place of the last line here. If you install with
`-m 0755` and narrow the mode after, every user may run playpen in
between. If you have a
playpen checkout, `verify-release.sh` checks more than the digest; put
it in place of the `sha256sum -c` line that names the tarball, with the
checkout's path (here `CHECKOUT`) written out:

```sh
  CHECKOUT/packaging/verify-release.sh "$d/playpen-0.2.1-x86_64-linux-musl.tar.gz" SHA256 REVISION &&
```

It runs nothing from the tarball. A pass proves that the tarball has
that digest, holds only the expected six files with the expected modes,
that they match `SHA256SUMS`, that `playpen` is a static x86-64 binary
(no program interpreter, no needed libraries, not linked with glibc), and that `REVISION` names
the commit you gave. `REVISION` is the builder's claim: to tie the bundle to a commit,
rebuild that commit with `packaging/build-release.sh` and compare the
digests.

The `.sha256` file published next to a tarball proves only that the
download is whole: whoever can replace the tarball can replace it too.

On Ubuntu, install the packages and load the profile, from the bundle's
directory. `apparmor/playpen` is `packaging/apparmor/playpen` of the
bundle's revision. `passt` is needed only for runs with network access.
The profile lets `/usr/local/bin/playpen` itself create user namespaces,
and nothing it starts: the command, everything the command starts (a
program with a profile of its own, or playpen itself, included), the
`--fixture` helper, and the helpers (`nft`, `newuidmap`, `newgidmap`,
`busctl`) run with the child profile `playpen//command` stacked on
`playpen`, which refuses it; `pasta` starts unconfined. So `unshare -Ur`
inside a run fails, as the restriction intends. With this release's
binary, a run refuses to start under the profile Playpen shipped before
(`flags=(unconfined) { userns, }`): load this one. For another install
path, change `@{playpen}` at the top of the profile. A user who may run
playpen can still get a user namespace with every capability in it, by
joining the one a run's command is in (`setns` on its
`/proc/PID/ns/user`) or by tracing playpen: the profile limits which
program creates user namespaces, not which user gets one (DESIGN.md,
section "AppArmor"). If the restriction must hold for other users, let
only a group execute playpen. A program the command starts cannot
execute `pasta` under the profile, so a rootless container inside a run
cannot use it. DESIGN.md, section
"AppArmor", says what each rule grants. The bundle's binary is static: a
dynamically linked playpen at that path would let anyone run code under
the profile, user namespaces included, with `LD_PRELOAD` or `LD_AUDIT`,
since the loader runs it before `main`. Do not install a playpen you
built yourself (`cargo build` makes a dynamic one) at
`/usr/local/bin/playpen` while the profile is loaded; the build script's
check (`verify-release.sh`) refuses a dynamic binary, the install
command does not. A binary elsewhere is refused,
naming the AppArmor setting. Do not point the profile at a path you can
write; it would let anything you put there create user namespaces.

```sh
sudo apt install uidmap nftables passt
sudo install -m 0644 apparmor/playpen /etc/apparmor.d/playpen
sudo apparmor_parser -r /etc/apparmor.d/playpen
```

To let only the members of a group run playpen (and so get its user
namespaces), make the group, then install with this line, in the
bundle's directory, in place of `sudo install -m 0755 …`. Use the same
line at each upgrade. Then check the mode:

```sh
sudo groupadd playpen-users
sudo usermod -aG playpen-users USER
sudo install -o root -g playpen-users -m 0750 playpen /usr/local/bin/playpen
stat -c '%a %U:%G' /usr/local/bin/playpen     # must print: 750 root:playpen-users
```

`install` removes the old file and makes the new one readable and
writable by root only (0600). Then it sets the owner and group, and last
the mode. So the binary is never wider than 0750 root:playpen-users.
`strace` showed this order for GNU `install` (coreutils 9.12) and for
Ubuntu's `install` from rust-coreutils 0.10 (26.04) and 0.12 (26.10)
([docs/host-trials/](docs/host-trials/README.md), section 9).
A plain `sudo install -m 0755 …` sets the mode to 0755 and the group to
root again, and so opens the binary (and its user namespaces) to every
user.

To make an existing 0755 install group-only, narrow the mode first,
then change the group. Between the two commands only root may run it:

```sh
sudo chmod 0750 /usr/local/bin/playpen
sudo chgrp playpen-users /usr/local/bin/playpen
stat -c '%a %U:%G' /usr/local/bin/playpen     # must print: 750 root:playpen-users
```

(`chgrp` first would leave the binary 0755, so every user could still
run it, until the `chmod`.)

`playpen doctor` and `playpen qualify` work in this mode; do not open
the binary to other users for them. The command of a native run has a
subordinate ID, which is not in the group and cannot execute the
binary. Where the command would run playpen itself (`doctor`'s system
call filter probe, the `--fixture` helper, `qualify`'s NET-03 cases), the
run shows it a copy of the binary at the same path, the same bytes, which
that ID can run. The copy exists only inside that run (DESIGN.md, "The
run's copy of playpen in a group-only install").

On Arch, `newuidmap` is in the base system and no profile is needed:

```sh
sudo pacman -S --needed nftables passt
```

`--profile native` also needs a subordinate ID range for your account in
`/etc/subuid` and `/etc/subgid` (`useradd -m` makes one on both
distributions) and a systemd user manager, which a login session or
`loginctl enable-linger` gives. Then check the host and run a command:

```sh
playpen doctor --mode offline
playpen doctor
playpen run --profile native --no-network -- true
```

Each `doctor` exits 0 when its mode works; its `native:` rows check what
the profile needs. See [Check this host](#check-this-host).

### From source on Arch

The crate named `playpen` on crates.io is a different project: do not
run `cargo install playpen`. Install a revision you chose, with the
locked dependencies, from the repository or from a checkout at that
revision:

```sh
cargo install --locked --git https://github.com/bobisme/playpen.git --rev REVISION
cargo install --locked --path .
```

The binary goes to `~/.cargo/bin/playpen`. Install `nftables` and
`passt` as above. Do not use this on Ubuntu: the profile would have to
name a path you can write.

### Qualify on Ubuntu: the test-only profile

`playpen qualify --profile native --source CHECKOUT` runs the checkout's
tests against the installed binary. Under the profile `playpen`, everything
playpen starts, `cargo test` and the tests among it, gets
`playpen//command`, which refuses user namespaces: then neither the
playpen the tests run nor their own fixtures can create one, and no case
can pass. `apparmor/playpen-qualify` is a second profile for that, and for
nothing else. Load it only while you qualify, with the script the bundle
ships for that. In the unpacked bundle directory you installed from:

```sh
sha256sum -c SHA256SUMS &&
  apparmor/qualify-with-test-profile.sh \
    playpen qualify --profile native --source CHECKOUT --bones BONES
```

The script is short; read it before you run it. It runs `sudo` once, at
the start, to start a keeper: the same script as root, in its own
session, ignoring `INT`, `TERM` and `HUP`. Before the command runs, the
keeper copies `apparmor/playpen-qualify` and the script into its own
directory, which only root may write, refuses a file that declares any
profile but `playpen-qualify` (`apparmor_parser -N`), and loads the copy
with `apparmor_parser -r`; after that it reads nothing that you can
write, and takes nothing from your environment. It
watches the script: its PID, which the keeper accepts only when it is
an ancestor of the keeper's own process, with its start time, and a FIFO
in a private directory under `/tmp` that the script holds open; the
command runs in its own process group without it. Every second the
keeper checks, and it unloads the profile when the script has gone (its
PID ended or has another start time), when the FIFO says `done` or
reaches end of file, or when the ceiling has passed: 6 hours after the
load by default, set with `--max-hours H` before the command (at most
24). Nothing that the command or another process of yours can hold open
keeps the profile loaded after the script ends, `SIGKILL` included. The
keeper unloads by name, as the command below does (never by a file,
which the command could have changed), and reads the kernel's list of
loaded profiles, up to three times. No `sudo` runs then, so an expired
`sudo` timestamp does not matter. At the ceiling the keeper also sends
`TERM` to the script, which then exits 3: a qualify that runs past it
does not count, so give a longer one with `--max-hours` if you need it.
On an exit it can catch (the command finished with any status, or the
script got `INT`, `TERM` or `HUP`) the script writes `done` to the FIFO,
sends `TERM` to the command's process group and waits up to 30 s for the
keeper's verdict: if `playpen-qualify` is still listed, the keeper
cannot read the list, the keeper does not answer, or the keeper had
unloaded it before the command ended, it says so (with the command that
unloads it where that applies) and exits 3. Then it waits 10 s for the
command's group and sends `KILL`. Otherwise it exits with the command's
status (128 + N after signal N). After a `SIGKILL` of the script the
command runs on without the profile.

Do not copy `playpen-qualify` to `/etc/apparmor.d`. The profiles there
are loaded again at every boot, so a test profile left there after a
failed or interrupted qualify would stay loaded for good. Loaded from the
bundle directory, it is gone at the next boot at the latest. A crash of
the machine, or a keeper killed by root, leaves it loaded until then:
`playpen doctor` warns while it is loaded and prints the command that
unloads it, which needs no file:

```sh
echo -n playpen-qualify | sudo tee /sys/kernel/security/apparmor/.remove
```

While it is loaded, `qualify` asks AppArmor to start `cargo test` under
it, and the build, the test binaries and every program they start may
create user namespaces with every capability in them. The playpen the
tests run gets `playpen` stacked on it, so its runs are confined as
yours are: `unshare -Ur` in a run still fails. What it allows, and to
whom: the tests are built from the checkout you name, so any user who may
execute `/usr/local/bin/playpen` can run code of their choosing with user
namespaces while the profile is loaded, by qualifying a checkout of their
own. The profile attaches to no path, and a command in a run may not
change profile. The profile `playpen` has one `change_profile` rule for
it, which allows nothing while it is not loaded. Only playpen's own
process may ask for it while `kernel.apparmor_restrict_unprivileged_unconfined`
is 1. With that setting at 0, any local user, also one outside a group
that may execute playpen, can enter it with `aa-exec -p playpen-qualify`
and get user namespaces with every capability: one more reason to load
it only while you qualify. Unload it before you unload or replace the
profile `playpen` (DESIGN.md, section "AppArmor"). Without it, `qualify` starts no case on such a host: each
is `unsupported`, naming `playpen-qualify` as the missing prerequisite.
The report's `driver.apparmor` says whether it was loaded. Arch needs
neither profile.

### The observer service

`playpen run --profile observed-native` needs the observer service, a
systemd unit that loads the sensor as root and then runs as a system user
of its own. On a host with AppArmor, load this release's profile too
(above), and install playpen at the path it names: an observed run's
command gets the child profile `playpen//observed` stacked on `playpen`,
which keeps it from signalling or tracing anything outside the run, from
mounting, and from the service's directories, the BPF filesystem and
cgroup files. Where AppArmor is enabled and playpen does not run under
that profile in enforce mode, `--profile observed-native` refuses and
runs nothing; where
AppArmor is not enabled, the run's report says the observer's guard
stands alone (`observer.second_layer`). If `observer.conf` names other
directories than the packaged ones, change `@{playpen_observer}` at the
top of the profile. Install the binary first (above), then, as root, from
the installed binary:

```sh
sudo /usr/local/bin/playpen observer install --operator alice
```

Name each user who may start observed runs with `--operator`. Install
writes the unit, sysusers and tmpfiles files under `/usr/local/lib`, adds
the user `playpen-observer`, writes `/etc/playpen/observer.conf`, and
enables and starts `playpen-observer.service`. The journals
(`/var/lib/playpen/observer`) and the status log (`/var/log/playpen/observer`)
must be on two different filesystems, each ext4, xfs, btrfs or f2fs: mount
another filesystem at `/var/log/playpen`, or name one with `--status-dir`.
Two subvolumes of one btrfs are one filesystem here.
A directory named with `--state-dir` or `--status-dir` must be the
service's own: new, empty, or one an earlier install made. It must be
below directories only root can change: a sticky directory anyone can
write, such as `/var/tmp`, is refused too. Its path may hold only ASCII
letters, digits and `/ . _ - + @ : , =`; this is a limit, and other
characters that `systemd-tmpfiles` would read as written (`données`, `~`,
`#`, `(`, `*`) are refused as well. Install refuses otherwise and says
why. It also refuses when the installed journals or status log
cannot be found (their filesystem not mounted), so that no open run is
lost and the log is not split, and the service refuses to start then
too: mount the filesystem and start it again. Each check that can run
before install changes the host runs then, so a refusal (exit status 2)
leaves the host as it was. Those that need the IDs of the user
`playpen-observer` run with the user's IDs if it is there already, and
again once `systemd-sysusers` made it; refused then, install exits 1 and
says to run `observer uninstall`, which removes what it made.

Install keeps each status log with the journals of its runs. A move of
the status directory alone (`--status-dir` without `--state-dir`), away
from a status log that names runs, is refused: move both, or neither.
So is a move of the state directory alone (`--state-dir` without
`--status-dir`) away from journals, probe journals or verdicts; a state
directory no service ran on holds none, and may move alone. So is an install whose status directory is not the one beside the
journals an earlier install left (it has no evidence ID), or whose two
directories hold two installs' evidence IDs. A move of both gives the new
pair an evidence ID of its own, so a later install that puts the old
state directory beside the new status directory, or the new beside the
old, is refused too.

Install records an evidence ID in the state directory, in the status
directory and in `/etc/playpen/observer.evidence`; uninstall, an
install and the service refuse when one of them is missing. If the
directories are the installed ones and only a record was lost, the
refusal names the repair, which root does once:

```sh
# The record lost: copy it back from the state directory.
sudo install -m 0644 -o root -g root /var/lib/playpen/observer/evidence-id /etc/playpen/observer.evidence
# The status directory's ID lost: copy it back from the record.
sudo install -m 0644 -o root -g root /etc/playpen/observer.evidence /var/log/playpen/observer/evidence-id
# The status directory lost with its disk: make it again, then copy its ID back as above.
sudo systemd-tmpfiles --create /usr/local/lib/tmpfiles.d/playpen-observer.conf
```

A damaged record is written again from the state directory with the
first command.

Restart the service after any change of `/etc/playpen/observer.conf`. Its
guard, which keeps a run's command from the service's files, protects the
file that was there when the service started. An editor that saves by
renaming a new file over the old one, as many do, leaves the new file
unguarded until the restart. A restart ends every observed run.

At each start the service checks that its guard refuses a run each of its
own files and directories, and does not start otherwise. Its log
(`journalctl -u playpen-observer`) then says "the guard does not refuse a
run" with each path and what to do about it, or "cannot check that the
guard refuses a run" with the reason, for example that another security
module refused first. No setting turns the check off. An `observer install`
that upgrades a running service does not wait for the new start, so it can
exit 0 although the check then refuses it: once the old service has stopped,
`systemctl is-active playpen-observer` says `active` only if the new one
started.

No release has the following fault: v0.2.1 and every earlier release have
no observer service, and the first release that has one has the fix. A
service built from a commit before this fix may not guard `observer.conf`
when the file is on an overlay mounted with the inode index off, came with
the image and was edited in place. Such a build also reports 0.2.1, so
`--version` does not tell them apart. In the checkout, at the commit it was
built from, this prints the fix if the build has it, and nothing if not:

```sh
git log --oneline --grep='(bn-axz3)'
```

This shows the mount that holds the file, which may be the root filesystem
(`-u` because findmnt otherwise cuts long options short without saying so,
and `index=` comes late in them):

```sh
findmnt -u -T /etc/playpen/observer.conf
```

If its type is `overlay`, look for `index=` in its options. With none, the
overlay module's default applies: `N` in
`/sys/module/overlay/parameters/index` is off. A restart alone does not
help. Until you upgrade, write the file anew, then restart:

```sh
sudo cp /etc/playpen/observer.conf /etc/playpen/observer.conf.new
sudo mv /etc/playpen/observer.conf.new /etc/playpen/observer.conf
sudo systemctl restart playpen-observer
```

To upgrade it, install the new binary, then run the same `observer install`
again. The running service stops admitting runs at once and ends its
open runs, as it ends a run at a violation; the new binary then starts.
Any stop of the service does the same: `systemctl stop`, an upgrade, a
shutdown or a reboot. A run the stop ended reads incomplete (`stopped`),
and its report names the stop as its stop reason. The stop takes about
45 s at most when every task of the runs ends. The service never exits
while a task of a run it admitted is still alive: one that outlives
`SIGKILL` (in uninterruptible sleep, say) keeps the service up, killing
it again each second, and `systemctl status playpen-observer` and the
service's log name its PID. So the unit has no stop timeout
(`TimeoutStopSec=infinity`). A shutdown or a reboot still waits for the
service only up to the shutdown target's job timeout (30 minutes by
default with systemd 262), then the service is killed and a run still
open reads incomplete. `SIGHUP`, `SIGQUIT`, `SIGUSR1` and every other
signal that would end the service, the real-time signals 32 to 64 among
them, stop it as `SIGTERM` does; only `SIGKILL` ends it at once. A journal failure, a full disk say, ends every
admitted run as a stop does, and the service then exits 3; such a run's
report says the journals failed. A run open when the service was killed
(`systemctl kill --signal=SIGKILL playpen-observer` ends such a wait) or
the host reset reads incomplete too, never clean.

To remove it, end every observed run, then run `sudo
/usr/local/bin/playpen observer uninstall`. It refuses while a run's
journal is open and changes nothing; a run a killed service left open is
closed out (incomplete) when the service starts once. A journal that
cannot be read (not a regular file, or too large) is closed out by
nothing, a start included: keep a copy of it as that run's evidence and
move it out of the journal directory, then uninstall. The service
marks each run's journal closed once its `CLOSE` is on the disk
(`run-<id>.closed`), and uninstall then reads only that `CLOSE`, so a
host with many closed runs is checked in a few small reads each. A mark
that does not match its journal (another length, or no `CLOSE` where it
says) keeps the run open for good, as a journal that cannot be read
does: keep the run's files and move them out. Uninstall also refuses
when the journal directory holds more than 300,000 entries (100,000
closed runs at the three files each keeps), which a start does not
change: move closed runs' files out. It refuses too past 16 GiB of
journals it must read whole (journals with no mark, such as those an
earlier version wrote): the service marks those after it starts, one at
a time while no run is open, and says `marked N closed journal(s)` on
its stderr when done; or move closed journals out. Uninstall keeps the journals, the
status log and the user that owns them. When they are not at the default
paths, it records them in `/etc/playpen/observer.kept` before it removes
the configuration, so that a later `uninstall --purge` purges them and
not the default paths; an install that names them again takes them back
from the record. A `--purge` removes the default journal and status
directories too when they are there beside the configured or recorded
ones (left by a plain uninstall of an install at them), or refuses,
changing nothing, and names them; uninstall names every one of these
directories that is still there, and never says no file of the service's
is left while one is. Install and uninstall leave no
`/var/lib/playpen-qualify`, which holds the lock they share with
`qualify --profile observed-native`, unless it holds anything else or
cannot be removed (a filesystem is mounted there, say); then they name it
on stderr with the reason, and their exit status is what it would have
been. If that lock is removed or replaced while one of them runs, another
of these commands may have run at the same time: it says so, and exits 1
if it would have succeeded. While it holds the record of a qualification that did not finish,
both refuse, `--purge` too. A `--purge` refuses, changing nothing, when a
journal or status directory that the configuration or that record names
is not there: its filesystem may not be mounted. Mount it and try again,
or, if it was removed, delete its line from the record. A `--purge`
that fails midway (a status log that is a mount point, say) finishes
the uninstall, says what it removed and kept, and exits 1; it empties
both directories before it removes either, and the record notes a
directory it removed before it failed, so what is left keeps its
records, and `uninstall --purge` run again once the cause is gone
finishes. A record that is there but is not root's or does not parse
makes install and uninstall refuse, changing nothing, until it is
restored. So does a damaged record of the directories install made
(`/etc/playpen/observer.made`, `/etc/playpen/observer.roots`, or
`made-above` in a state directory): the refusal names it and its
repair, and it is never removed or written again, which would leave the
directories it names in no record. Uninstall removes the empty
directories install made, also those made by an install that was refused
or failed, and the journal and status directories of an install that
failed before it wrote its configuration, when they are still the ones it
made and hold only what install put there. Such a directory that is not
there is kept in its record (`/etc/playpen/observer.roots`), with the
directories install made above it, until it is there again or its line
is deleted. `--purge` removes the journals and the status log too, and
the directories above them that install made, never one that was there
before. Install marks each directory it makes, journal and status
directories included, with the extended attribute `trusted.playpen.made`,
and uninstall removes only a directory that still holds the mark: one
made again in its place does not, unless root gave it the mark back (a
copy or restore that keeps extended attributes). Uninstall names each
directory install made that it keeps, and why: it is not empty, it does
not hold the mark, or it is above evidence uninstall kept, whose record
it keeps for a later uninstall. On a filesystem without `trusted.`
attributes, install says so and does not record the directory, and
uninstall keeps it.

An operator can change the group, the mode and the access control list
of their own directory below `/run/playpen/observer/operator`; the
service sets them back when it starts, and says so in its log, rather
than refuse to start. This was tested under systemd in a
disposable guest only (`tests/guest_lifecycle.rs`, `tests/guest_reboot.rs`),
not on a distribution's own boot.

### Upgrade

Install the new bundle as [From a release bundle](#from-a-release-bundle)
says, in a new directory: check its digest, then `sudo install` puts the
new binary over the old one. On Ubuntu, install and load the new
bundle's profile with the same two commands; a binary may need the
profile of its own revision (this release's `qualify` needs the rule for
`playpen-qualify` that the earlier profile lacks). If only a group may run
playpen, install the binary with the group's line, `sudo install -o root
-g playpen-users -m 0750 playpen /usr/local/bin/playpen`, not with
`-m 0755`, and check that `stat -c '%a %U:%G' /usr/local/bin/playpen`
prints `750 root:playpen-users`. Then run
`playpen cleanup` as each user of playpen: it removes what killed native
runs of the earlier binary left, as the first native run of the new one
also does as it starts.

```sh
sudo install -m 0644 apparmor/playpen /etc/apparmor.d/playpen   # Ubuntu
sudo apparmor_parser -r /etc/apparmor.d/playpen                 # Ubuntu
playpen cleanup
```

### Uninstall

First stop every playpen run: end its command, or stop `playpen run`
with Ctrl-C in its terminal. Do not remove anything while a run is
alive. Its directory and the profile that confines it would go while it
still runs.

Then do the three stages below, in this order:
1. Each user runs `playpen cleanup`, removes a source install of their
   own, and checks that no run of theirs is left. This stage removes
   nothing that a run uses.
2. Root makes the installed binary non-executable, so that no run can
   start from it, checks that no run is alive, and removes the binary
   (and on Ubuntu the profiles and the group).
3. Each user checks again that no run of theirs is alive, and removes
   `~/.cache/playpen`.

Uninstall does not remove `/run/user/UID/playpen`. That directory holds
the lock of each ID a run takes (on the Arch development host, 64 files
of 5 bytes). A run that starts while it is removed would hold its lock
on a file that is no longer at that path, and a later run could take the
same ID. It is on
the user's runtime directory, a tmpfs that systemd removes. pam_systemd(8)
says of `$XDG_RUNTIME_DIR`: "It is automatically created the first time
a user logs in and removed on the user's final logout." user@.service(5)
says that user-runtime-dir@UID.service "creates the user's runtime
directory /run/user/UID when started, and removes it when it is
stopped". With lingering on (`loginctl show-user UID -p Linger` says
`yes`), the user manager stays after logout, so the directory stays
until the user manager stops, at the latest at reboot.

Each block checks for runs with `pgrep -x playpen`, which matches a
process named `playpen` from any path: the installed binary, a source
install in `~/.cargo/bin`, or a copy elsewhere. It goes on only when
`pgrep` exits 1 (no process found).
- Exit 0: it found `playpen` processes. It lists them, and the block
  stops with a message.
- Any other exit: `pgrep` failed, so there was no check. The block stops
  with a message that says so.

**Stage 1**, as each user of playpen:
- `playpen cleanup` removes what killed native runs left. A killed run
  can leave a copy owned by a subordinate ID under
  `~/.cache/playpen/runs`, which `rm` cannot remove. `cleanup` leaves
  alone a run that is still alive, and counts it from the locks it holds:
  in `live` a run of `~/.cache/playpen`, with a workspace copy or not, and
  in `live_elsewhere` a native run under another `XDG_CACHE_HOME`. It
  does not see a run that holds no lock: one of the default profile, or
  of `--profile native --identity caller`, without a workspace copy. The
  `pgrep` checks see those too.
- The lines stop with a message while `live` or `live_elsewhere` is not
  0, and stop if `cleanup` did not finish (exit not 0).
- Then they remove your source install (`cargo uninstall playpen`), if
  `~/.cargo/bin/playpen` is there, so that no copy of yours can start a
  run. `cleanup` needs a binary, so this comes after it. The check
  after it sees a run that a copy started before it went.

```sh
{ pgrep -a -u "$(id -u)" -x playpen; s=$?
  case $s in
  1) ;;
  0) echo "playpen: the runs above are still alive; stop them, then run this again" >&2; false ;;
  *) echo "playpen: pgrep failed (exit $s), so runs were not checked" >&2; false ;;
  esac; } &&
  c=$(playpen cleanup --format json) &&
  case $c in
  *'"live":0,"live_elsewhere":0,'*) ;;
  *) echo "playpen: a run is still alive; stop it, then run this again" >&2; false ;;
  esac &&
  { [ ! -e ~/.cargo/bin/playpen ] || cargo uninstall playpen; } &&
  { pgrep -a -u "$(id -u)" -x playpen; s=$?
    case $s in
    1) echo "playpen: stage 1 done" ;;
    0) echo "playpen: the runs above are still alive; stop them, then run this again" >&2; false ;;
    *) echo "playpen: pgrep failed (exit $s), so runs were not checked" >&2; false ;;
    esac; }
```

**Stage 2**, as root, once every user has done stage 1:
- The first line makes the binary mode 0700, so that only root can run
  it. No new run can start from it after that, and a run that started
  before it is seen by the check that follows.
- The check looks for every user's `playpen` processes.
- If the check stops the block, the binary stays at 0700. Stop the runs
  it lists and run the block again. To keep playpen instead, put back
  the mode from [Install](#install) (`0755`, or `0750` for the group on
  Ubuntu).

```sh
sudo chmod 0700 /usr/local/bin/playpen &&
  { pgrep -a -x playpen; s=$?
    case $s in
    1) ;;
    0) echo "playpen: the runs above are still alive; stop them, then run this again" >&2; false ;;
    *) echo "playpen: pgrep failed (exit $s), so runs were not checked; nothing was removed" >&2; false ;;
    esac; } &&
  sudo rm /usr/local/bin/playpen
```

On Ubuntu, use these lines in place of the last block. They make the
binary 0700 and check for runs in the same way. They also remove the
test-only profile if a qualify left it loaded, and check that the kernel
no longer lists it (it is never in `/etc/apparmor.d`; see
[Qualify on Ubuntu](#qualify-on-ubuntu-the-test-only-profile)). Then they
unload and remove the profile, and remove the group. If you did not make
the group, the last line says that it does not exist. That line runs
last, so everything before it is done by then:

```sh
sudo chmod 0700 /usr/local/bin/playpen &&
  { pgrep -a -x playpen; s=$?
    case $s in
    1) ;;
    0) echo "playpen: the runs above are still alive; stop them, then run this again" >&2; false ;;
    *) echo "playpen: pgrep failed (exit $s), so runs were not checked; nothing was removed" >&2; false ;;
    esac; } &&
  if sudo grep -q '^playpen-qualify (' /sys/kernel/security/apparmor/profiles; then
    echo -n playpen-qualify | sudo tee /sys/kernel/security/apparmor/.remove
  fi &&
  [ "$(sudo grep -c '^playpen-qualify (' /sys/kernel/security/apparmor/profiles)" = 0 ] &&
  sudo rm /usr/local/bin/playpen &&
  sudo apparmor_parser -R /etc/apparmor.d/playpen &&
  sudo rm /etc/apparmor.d/playpen &&
  sudo groupdel playpen-users
```

**Stage 3**, as each user, after stage 2 has succeeded. The lines stop
while `/usr/local/bin/playpen` is still there or a `playpen` process of
yours is alive, and then remove `~/.cache/playpen` (with `qualify`'s
build). If someone still starts a run from a copy of playpen they kept
or renamed, this removal can harm only that user's own run (its
directory under `~/.cache/playpen/runs`). It cannot let two runs take the
same ID, because the ID locks are not removed.

```sh
{ [ ! -e /usr/local/bin/playpen ] ||
  { echo "playpen: /usr/local/bin/playpen is still there; do stage 2 first" >&2; false; }; } &&
  { pgrep -a -u "$(id -u)" -x playpen; s=$?
    case $s in
    1) ;;
    0) echo "playpen: the runs above are still alive; stop them, then run this again" >&2; false ;;
    *) echo "playpen: pgrep failed (exit $s), so runs were not checked; nothing was removed" >&2; false ;;
    esac; } &&
  rm -r ~/.cache/playpen
```

If `rm` says that it cannot remove a file under `~/.cache/playpen/runs`,
that is a copy owned by a subordinate ID. A run killed between stages 1
and 2 leaves one. Install playpen again, run `playpen cleanup`, and do
the stages again, or remove that directory as root.

Each block stops at the first command that fails, and the commands
after it do not run.

### Where the native profile was tested

| Host | Kernel | Result |
| --- | --- | --- |
| Arch Linux | 7.3.6-arch1-2 | runs |
| Ubuntu 26.10 | 7.3.0-11-generic | runs, once `uidmap` is installed and the profile loaded |
| Ubuntu 26.04 LTS, HWE edge kernel | 7.3.0-10.10~26.04.1 | runs, once `uidmap` is installed and the profile loaded; on 2026-12-01 this kernel was only in `resolute-proposed` |
| Ubuntu 26.04 LTS, its own kernel | 7.0.0-43-generic | refused: Landlock ABI 8 is too old for either profile; nothing is run |

On 2026-12-03, on Arch Linux, Ubuntu 26.10 and Ubuntu 26.04 LTS on the
HWE edge kernel, the release bundle of `3267398` was installed as an
upgrade of a trial baseline bundle (`678b527`), as [Install](#install)
and [Upgrade](#upgrade) say ([docs/host-trials/](docs/host-trials/README.md),
section 9). On Ubuntu only the group `playpen-users` could run it,
throughout.
- The release's `playpen cleanup` removed a run that the baseline left
  when its launcher was killed.
- The release's `qualify --profile native --source --bones` passed every
  row on all three hosts. On Ubuntu it ran under the test-only profile,
  and after it `playpen doctor` reported every check ok.
- The baseline's own qualify passed on Arch only. On Ubuntu it was
  stopped after 30 min by a hang in its tests that the release's tests
  do not have.
- [Uninstall](#uninstall)'s three stages, as written here (the Ubuntu
  block on Ubuntu), each exited 0 with no run alive. They left no binary,
  profile or `~/.cache/playpen`, and on Ubuntu no group. They left only
  the ID locks in `/run/user/UID/playpen`, and systemd removed
  `/run/user/UID` within 2 s once the user's manager was stopped
  (`loginctl terminate-user`). The check for live runs was tried on the
  Arch development host only.

The rest of this section is older. These are disposable guests without a network device
([docs/host-trials/](docs/host-trials/README.md)), on 2026-11-30 and
2026-12-01, each with a release build of `c184c79` or `d2ff0e5` copied
to `/usr/local/bin/playpen` by hand, not from a bundle. On the three
hosts that run it, a workspace copy took writes and the `--ro` directory
beside it refused them, the host tree was unchanged, a memory ceiling
killed the command and said so. Of the 31 native runs that started, 28
reports showed every layer. The other three, the memory-ceiling runs, claim
no identity: a run killed by a signal shows no proof that the command
started, so the report gives only an identity error. The kernel log, not
the report, showed those commands killed under the subordinate ID. On
Ubuntu, before the steps above, each run was refused with a message that
names `newuidmap` or the AppArmor setting. For an account with no
systemd user manager, only `--identity caller --without-limits` ran.
Egress was not tried in a guest.

Workloads, on an Arch host with Linux 7.3.6 (2026-12-01, `d2ff0e5`),
against the same command unconfined. The first four ran with
`--workspace-copy` and `--no-network`, the unconfined command on a copy:

- a Rust workspace's `cargo test --offline`, with the same toolchain
  inside and the download cache of its ONNX Runtime build granted
  `--ro`: 46 test binaries (about 2,500 tests) ended alike, the host tree
  was unchanged, a write outside the workspace failed, and killing
  playpen mid-build left no process of the run and removed its cgroup.
  `tests/acceptance.rs` repeats this on a checkout you name;
- `bun test`, with bun's directory from the version manager granted
  `--ro`: 55 of 55 passed in both;
- a Python suite through `mise exec`, with `--env MISE_DATA_DIR` and
  mise's data, configuration and state directories granted `--ro`: 138
  passed in both;
- `rust-analyzer analysis-stats` on playpen's tree, with the cargo
  registry and the toolchains granted: it ran to the end;
- `curl`, without a workspace and with network access: it reached an
  approved `https://` server once the trust store was granted, and was
  refused on a port that was not approved.

Not tested: a distribution without systemd, architectures other than
x86_64, SELinux, Ubuntu on real hardware rather than in a guest,
the workloads above on Ubuntu, and keeping what a build produced: the
copy is always discarded.

### What the native profile does not claim

The report's `native` object is playpen's account of what it set up
(`"observation": "self diagnostics"`). Nothing outside the run checks
what the command did: `"effect_coverage": "not_assessed"`. `playpen
qualify --profile native --source CHECKOUT` runs the native rows ADM-01,
ADM-02, OBJ-01, OBJ-02, OBJ-03 (inherited descriptors), LIFE-01, LIFE-02
(memory and tasks) and NET-03 (the system call filter and host Unix
sockets) from the checkout's tests against the installed binary, and
names its path and SHA-256. On Ubuntu every case needs the test-only
profile `playpen-qualify` loaded while `qualify` runs ([Qualify on
Ubuntu](#qualify-on-ubuntu-the-test-only-profile)): OBJ-02's bind-alias
case and the other fake-host tests in `tests/native.rs` make a user
namespace of their own with `unshare`, which AppArmor's restriction leaves
without capabilities, and the profile `playpen` refuses user namespaces
to everything playpen starts. Without it, `qualify` reports every case
`unsupported`, naming it. Ubuntu's
`newuidmap` is setuid root, which does nothing inside that namespace, so
the fake host needs `setcap` (libcap2-bin) to give copies of the tools
file capabilities there. A plain
`cargo test` there prints `SKIPPED:` for them, naming the test profile,
and `qualify` reports a skipped case as incomplete, not passed. The
other required row, `WORKLOAD-bones-offline`, runs `tests/acceptance.rs`
on the Bones checkout that `--bones` names; without `--bones` it is
`unsupported`.

These cases are not tested and not claimed:

- the thread that started the sandbox exiting while the rest of playpen
  goes on (playpen's whole process dying is tested);
- losing the message that says the command started, followed end to end;
- descriptors passed to the command over a socket, and mapped memory
  (standard streams and `/dev/shm` are tested);
- CPU, descriptor and output pressure (the memory and task ceilings are
  tested);
- a freeze racing a kill or the command's exit.

## The hostile preview (experimental)

`--profile hostile-preview` runs the command in a disposable Firecracker
guest instead of on the host. It is a preview: it is experimental, it is
off unless you pass `--experimental-hostile-preview`, and it claims only
what this section says was qualified. It claims no protection against a
bug in Firecracker or KVM: a guest that escapes the VMM holds what the
VMM holds (its subordinate ID, its jail, `/dev/kvm`, the TAP, the
read-only images and the vsock sockets). [docs/spec.md](docs/spec.md),
"The hostile preview", says exactly what a run does, and
[docs/sandbox-plan.md](docs/sandbox-plan.md) §14.18 records how it was
built and tested.

What the guest gets from the host: the guest kernel and a read-only root
image with Python 3.13, a read-only copy of `--workspace-copy DIR` as its
input at `/run/input`, a writable `/tmp` in the guest's own memory,
`eth0` behind the same kind of firewall as a native run (only the
approved IPv4 addresses, ports and protocols pass, and every other packet
is dropped and counted), and a vsock channel that brings back its output
and the `--export` files you name. Nothing of the host is mounted
writable in the guest.

### Set up

The commands below are those of the hidden `playpen hostile` group.

1. Fetch the pinned Firecracker (v1.18.0, x86-64). It is checked against
   the SHA-256 compiled into playpen and kept where only you can write:

   ```sh
   playpen hostile fetch
   ```

2. Install the guest kernel and root image. Build them, or download them
   once your playpen's release carries them.

   **Build them** from a checkout of the revision your playpen was built
   from (its `REVISION`), and install them. This works for any playpen.
   The build downloads about 230 MB of pinned, signature-checked sources,
   needs `bash`, `bwrap` (unprivileged user namespaces), `curl`, `gpgv`,
   `gpg`, `xz`, `sha256sum` and `python3`, and about 2 GB of disk, and is
   reproducible: it fails unless both outputs equal the pins in
   `packaging/guest/guest.lock`. `install-guest` checks them again against
   the pins compiled into playpen, and installs nothing unless both
   match. It also refuses while a hostile run is using the images, naming
   the process; run it again once the run ends. A run that finds an
   install going on waits for it, up to 30 s:

   ```sh
   packaging/guest/build-guest.sh fetch /var/tmp/guest-dl
   nice packaging/guest/build-guest.sh build /var/tmp/guest-dl /var/tmp/guest-out
   playpen hostile install-guest /var/tmp/guest-out
   ```

   **Or download them** from your playpen's release:

   ```sh
   playpen hostile install-guest --download
   ```

   A playpen's `--download` works only once the release of its own
   version carries the two images. No release does yet: v0.2.1 and every
   earlier release came before `guest.lock`, and the images go on the
   first release whose binary compiles in this `guest.lock` (see
   "Publishing the guest images" below). Until your version's release
   carries them, the download fails (HTTP 404), installs nothing and says
   to build them as above.

   The download fetches `vmlinux` and `rootfs.ext4` over HTTPS from
   `https://github.com/bobisme/playpen/releases/download/vVERSION/`, where
   VERSION is what `playpen version` prints. It reads no more of each than
   the size compiled into playpen, and installs them only if both have the
   SHA-256 and size compiled into playpen. It checks them with the same
   code that installs a build, so the server and any redirect decide
   nothing. `--url URL` takes them from a mirror in place of the release
   (`URL/vmlinux`, `URL/rootfs.ext4`), with the same checks; a URL with a
   user name or password is refused. A transfer that stalls (under 1 KiB/s
   for 30 s) fails, and one transfer may take at most an hour.

   If the download is killed, `curl` dies with playpen, and the images it
   had begun are left in a directory `.guest-download-…` in the cache's
   `playpen` directory (`~/.cache/playpen`), up to about 150 MB. Nothing in
   `guest` changes. The next `--download` removes that directory before it
   starts, and says so; `install-guest DIR` leaves it.

3. Run:

   ```sh
   playpen run --profile hostile-preview --experimental-hostile-preview \
     --allow 192.0.2.10:443/tcp --workspace-copy . \
     --export /tmp/out.txt --artifacts ./artifacts \
     -- python3 job.py
   ```

   With `--pass` in place of `--allow`, do not suspend the run: under this
   profile, a pass that does not answer for 3 seconds, or playpen stopped
   (Ctrl-Z too) for more than a few seconds, ends the run. "How a
   pass-backed run ends", above, has the times.

`playpen doctor`'s `hostile: /dev/kvm access` line says which VMM identity
a run would get on this host.

### When a run ends: problems and notices

After the guest is gone, playpen checks that the run left nothing behind,
and that nothing on the host has mounted the run's files.

- **A problem** means that something was left, or that playpen could not
  tell. The run fails with "the run was not cleaned up" and exit status 1,
  whatever the command's own status, and `hostile.teardown.problems` in the
  report names it.
- **A notice** means that playpen could not look at a mount, one that has
  stopped answering or that you may not enter, and that it is not a mount
  of one of the run's files or directories. It does not change the run's
  result or exit status. stderr and `hostile.teardown.notices` name the
  mount. A hung
  network mount is the usual cause; it adds at most 6.5 s to the end of the
  run. When the mount is of a directory that the run's files are in, the
  notice says that they can be seen through it, as they can through the
  filesystem's own mount.

For a mount of the filesystem that holds the run's files, by default the one
with `~/.cache`, playpen can tell this only on ext4, btrfs, overlay and
tmpfs. On any other filesystem, xfs for one, such a mount is a problem and
the run fails: dockerd's own mounts under `/var/lib/docker` can be of that
kind, when they are on the same filesystem as the run's files.
docs/spec.md, "The hostile preview", has the exact rules.

### Stopping a hostile run

Ctrl-C, `SIGTERM`, `SIGHUP` and `SIGQUIT` stop a hostile run. What they do
depends on when they come:

- **While playpen prepares the run**, nothing is run. playpen removes the
  run's files, writes the report, which says so, and exits with status 1,
  as a rule within a second.
- **While the guest runs**, playpen closes its network, ends the VM and
  reports the run as stopped, with exit status 1.
- **After the run has ended**, while playpen checks the images, removes the
  run's files, writes the report and shows the output, the first signal
  changes nothing: the result and the exit status stay as they were, and
  stderr says so. A second one, at least half a second after that line, gives
  up on what is left, and playpen exits with status 1. If it was still
  checking or removing, it writes the report, which names what was not checked
  and what is still there; that takes at most about 7 seconds, and as a rule
  much less. After that,
  playpen writes the report, and then shows the output, and there a second
  signal ends it at once. While the output is shown, the report is whole
  already, and only the rest of the output is lost. In the short moment when
  the report is written, its file may be left empty or cut off. A cut-off
  report is not valid JSON.

If nobody reads playpen's stderr, as with a terminal stopped by Ctrl-S or a
full pipe, playpen can wait there to write a message, and then answers none of
these signals until it is read. `SIGKILL` ends it. Only while it writes the
report and shows the output does a second signal still end it.

If the `--report` file is on a filesystem that has stopped answering, a dead
network mount for one, playpen cannot end until that filesystem answers. No
signal ends it, not even `SIGKILL`. When it waits there to write the report,
the run itself is over and the VM is gone. The same holds when playpen's stdout
or stderr goes to a file on such a filesystem, except that `SIGKILL` can end
some of these waits.

### What a killed run leaves behind

playpen removes a hostile run's files when the run ends. It cannot when it
is killed: by `SIGKILL`, by the kernel when memory runs out, or by a crash
of the host. Such a run writes no report, and leaves an empty `--report`
file. A stop signal (Ctrl-C, `SIGTERM`) does not do this: see "Stopping a
hostile run", above. The VM does not outlive playpen, but three directories can
stay:

- **`~/.cache/playpen/hostile/PID-NUMBER`** (under `$XDG_CACHE_HOME`, if you
  set it), the run's files. **It can hold secrets**: the command with its
  arguments, the variables given with `--env` and their values, the whole
  copy that `--workspace-copy` made, and, without `--artifacts`, what the
  command printed. It is about 4 MB plus the size of that copy. The pass is
  not in it. Only you and root can open it.
- **`playpen-hostile-PID-NUMBER`** in `$XDG_RUNTIME_DIR`, with the sockets to
  the VM.
- **`playpen-PID-NUMBER`** in the same place, with pasta's PID file.

The last two hold no data of the run. They go by themselves when your last
session ends, or at the latest at reboot. Without `$XDG_RUNTIME_DIR` they are
in `$TMPDIR`, or else in `/tmp`, and stay for as long as files there do.

With `--artifacts DIR`, what had arrived by then stays in `DIR`, where you
asked for it, and may be incomplete.

**Nothing removes these yet**, neither `playpen cleanup` nor a later run,
and nothing tells you that they are there. To remove them, end every playpen
run of yours first: the files of a live run are in the same place. These
lines do nothing while one is alive:

```sh
sh -c '
pgrep -a -u "$(id -u)" -x playpen
if [ $? -eq 1 ]; then   # 1: no playpen process was found
  rm -rf "${XDG_CACHE_HOME:-$HOME/.cache}/playpen/hostile"
  dir=${XDG_RUNTIME_DIR:-${TMPDIR:-/tmp}}
  rm -rf "$dir"/playpen-[0-9]*-[0-9]*
  unshare --map-root-user --map-auto rm -rf "$dir"/playpen-hostile-[0-9]*
else
  echo "a playpen is running, or pgrep failed: nothing was removed"
fi
'
```

(`sh -c` makes the block work from bash, zsh and fish alike.) The last `rm`
needs `unshare` because the sockets' directory belongs to an
ID of your subordinate range, which a plain `rm` may not enter. If the host
does not let you use `unshare`, leave that directory to the end of your
session.

### Publishing the guest images

The images are attached to the first release whose binary compiles in
this `guest.lock`: the release that ships the hostile preview. Its version
is set when it is cut. A playpen downloads from the release of its own
Cargo version, so the tag must be `v` and the `version` of `Cargo.toml` at
the release commit. To publish release X.Y.Z:

1. Make the release commit, which sets `version = "X.Y.Z"` in
   `Cargo.toml` (`maw release prepare vX.Y.Z`, then commit it). In a clean
   checkout of that commit, build the tarball and the two images. Both scripts
   refuse a checkout with changes or untracked files, and write to
   `target/release-bundle`. `build-guest-assets.sh` builds the images from
   `packaging/guest/guest.lock` and fails, writing no image, unless each
   equals its pin, SHA-256 and size:

   ```sh
   packaging/build-release.sh
   nice packaging/build-guest-assets.sh
   ```

2. Tag that commit and push it: `maw release vX.Y.Z`.

3. Create the GitHub release `vX.Y.Z` from that tag, with the three files
   attached under exactly these names:

   ```sh
   gh release create vX.Y.Z --verify-tag --title vX.Y.Z \
     target/release-bundle/playpen-X.Y.Z-x86_64-linux-musl.tar.gz \
     target/release-bundle/vmlinux \
     target/release-bundle/rootfs.ext4
   ```

4. Check, with the released binary and an empty cache home, that the
   download installs both images:

   ```sh
   mkdir /var/tmp/release-check && cd /var/tmp/release-check
   curl -fLO https://github.com/bobisme/playpen/releases/download/vX.Y.Z/playpen-X.Y.Z-x86_64-linux-musl.tar.gz
   tar -xzf playpen-X.Y.Z-x86_64-linux-musl.tar.gz
   XDG_CACHE_HOME=/var/tmp/release-check/cache \
     playpen-X.Y.Z-x86_64-linux-musl/playpen hostile install-guest --download
   ```

   It must print, for `vmlinux` and for `rootfs.ext4`, "downloaded from
   …/vX.Y.Z/…, checked against its pin and installed", and exit 0. Then
   remove `/var/tmp/release-check`.

5. In this README, replace "No release does yet" in the set-up step with
   the first release that carries the images.

### The `/dev/kvm` modes

- **World-accessible `/dev/kvm` (`0666`, as on the Arch host below).** The VMM runs as
  an ID from your subordinate range, with no groups and no capability.
  This is the only mode that was qualified.
- **Group-restricted `/dev/kvm` (`0660 root:kvm`, Ubuntu's default).** That
  ID cannot open the device, so the run is refused, naming the cause.
  `--accept-weaker-vmm` admits a VMM that keeps your own UID and groups
  in the same jail. That mode is not qualified on any host, and this
  README does not claim it.

### Where it was tested

| Host | Kernel | `/dev/kvm` | Result |
| --- | --- | --- | --- |
| Arch Linux, AMD Ryzen Threadripper 9970X | 7.3.8-arch1-1 | `0666 root:kvm` | `qualify --profile hostile-preview` passed all 10 rows (28 cases at `7f58295`, 30 at `5926cc6` and `d713cb6`) |

On 2026-12-15 the release bundle of `7f58295` (built by
`packaging/build-release.sh` from a clean checkout of that commit) was
unpacked, and with a new, empty cache home it fetched Firecracker,
installed the guest images that `build-guest.sh` had built, and ran
`qualify --profile hostile-preview` against itself: all 10 rows in 28
cases. The bundles of three earlier commits of this work (`be79806`,
`173853f`, `978f7b0`) had passed the same profile. The other tools were
pasta `2026_12_04.a39d958` and nftables 1.1.7, with Landlock ABI 11 and
LSMs `capability,landlock,lockdown,yama,bpf`. Every case ran against the
bundle's binary (its digests are below; qualify checked by `/proc/PID/exe`
and inode that it was the one that ran), except six planted cases, which
run the test build of the same revision. The rows: HOST-kvm; NET-01 for IPv4 TCP and UDP (only the approved ports reached the
receiver, and a refused port, the neighbouring address and the other
protocol on each approved port were dropped and counted); NET-05 (a stop's
and an expiry's cut of an established stream, and the firewall's own end
of it with playpen held stopped); VM-03 and VM-04 (a hostile guest on the
vsock channel, a killed VMM, a killed receiver and an output flood were
bounded, reported and cleaned up); VM-05 (no API socket, snapshot or
MMDS); the VMM's jail and the teardown; an independent receiver's bounds
under a flood; a Python package built and tested in the guest; and
PLANTS-refused (the binary is no test build). Each row but HOST-kvm has a
planted fault, which failed it. The qualify report and the logs are kept
outside the repository; plan §14.18 names the test behind each check.

On 2026-12-16 the bundle of `5926cc6` passed the same profile, now 30
cases: NET-01 also reads the guest's own errno for each refused try and
plants a run with no approval, the workload row compares the archive's
whole member list and plants a foreign member, and the VMM's jail checks
six of its restrictions from inside (Landlock's file and network rules,
and the filter's `TUNSETPERSIST`, `PR_SET_PDEATHSIG` and x32 rules). Its
guest images were installed by its own `install-guest`. So was the
bundle of `d713cb6`, which passed it too: from that commit on, the jail's
test weakening exists only in a test build, and `build-release.sh` fails
a binary that holds it. Neither is the release candidate whose digests
follow.

### Artifact digests

| Artifact | SHA-256 |
| --- | --- |
| Release candidate tarball `playpen-0.2.1-x86_64-linux-musl.tar.gz` (`7f58295`) | `c3cc3fb6f0337a17a317cf7eec93dac7d247a81c3928c83964111842078d94a0` |
| Its `playpen` binary | `07052371dbdf69c35a276ce99e4a8e0a3dfad88a4ae2bfd8c605a6557e6db558` |
| Firecracker `firecracker-v1.18.0-x86_64.tgz` (pinned) | `1ac8eec866dd5eea14efecf6323e22b23eea24054545338a5b34bc5bca6623cd` |
| Its `firecracker` binary (pinned) | `b33f46cd6d88834cf6a4f8d184f08f219809c636236bffd286d233a60602a2ba` |
| Guest kernel `vmlinux`, Linux 6.1.194 (pinned) | `9fd986001b0cb623591bd40152e9d28c0f263ff15c83aec5c6bf18228f58b3d9` |
| Guest root image `rootfs.ext4` (pinned) | `62b5c7cebafc0fd29a3621722381033fd613412039fc3d96c023228d86783880` |

The release candidate is not a published release: a release is built again
from its own commit, and its digests differ.

### What the hostile preview does not cover

Not covered, and not claimed:

- resistance to a VMM or KVM exploit: no test exercised a Firecracker or
  KVM bug;
- which process in the guest did what: the guest's processes are not
  attributed, and the guest's own statements (its exit status, the hashes
  it claims) are reported as claims;
- IPv6 (the guest kernel has none; the report says `not_assessed`);
- inbound connections to the guest;
- snapshots, the API socket and MMDS, which are off in every run;
- the group-restricted `/dev/kvm` mode (`--accept-weaker-vmm`), above;
- any host but the one in the table, and any other kernel, distribution or
  architecture;
- a real host without KVM (qualify was shown to fail on a device that
  cannot be used, not on a host that has none);
- the address playpen gives pasta's `--map-host-loopback`: the tests
  replace it to reach their receiver;
- a measurement from outside the run of the vsock channel's and the output
  flood's bounds (the rows read the run's own counts);
- for the installed binary, the VMM's Landlock scopes, which the jail's own
  check does not probe; `tests/vmm_jail.rs` shows them on a source build
  only. The release candidate of `7f58295` above also predates the check's
  probes of the Landlock network rules and of the filter's x32 and
  `PR_SET_PDEATHSIG` rules;
- the kernel and host tool versions in qualify's report, which does not
  record them (they are given above);
- workloads but Python: no Rust, Node or shell toolchain is in the image.

## Threat model

playpen guards against:

- accidents and misconfigured tools: a wrong target, a forgotten default
  host, a tool reaching for updates or telemetry;
- tools that follow redirects, or resolve names, to places nobody approved:
  the system resolver uses the sandbox hosts file, then the stub on the
  sandbox loopback, which answers only `--host` names and forwards nothing.
  A client that implements its own DNS, or DNS over HTTPS or TLS, still
  needs permission to reach its resolver;
- children and background processes of the command: they stay in the same
  sandbox and are killed when the command exits;
- the command trying to undo the guard: it cannot change the firewall,
  add addresses or interfaces, change routes, open raw sockets, or join
  another network namespace. It cannot read the pass or its ledger, and
  cannot read or replace the `--report` or `--capture` file: inside, each
  is `/dev/null`. A report replaced by moving a directory above it is
  found and written again, and playpen exits 1 (each is tested). It
  cannot change the pass's directory, which is hidden or read-only inside,
  so it cannot put back a pass after the owner's edit; a pass in or above
  the working directory is refused (see [Run under a Hallpass
  approval](#run-under-a-hallpass-approval));
- attempts that would fail before the firewall: with `--no-network`, or
  over an address family this host has no default route for, a packet to
  another host still reaches the firewall and is refused and counted. If
  playpen cannot set up the route, it says so at the start, and
  `--fail-on-drop` fails as unknown;
- side doors to the host's network: host daemons reached through Unix
  sockets anywhere in the file system (refused unless you `--expose`
  them), host abstract sockets, descriptors inherited from the caller, a
  network (TCP, UDP) socket as standard input or output, host IPC and
  shared memory, the display server (unless `--display`), and pushing
  input into your terminal for your shell to run later. Each is tested;
  DESIGN.md has the list, with what stays open;
- VM sockets (AF_VSOCK), on Linux 7.0 and later: the firewall does not see
  them, but the sandbox's network namespace is in the kernel's VSOCK mode
  `local`, so the command's VM sockets reach only the sandbox's own, not
  the hypervisor host from inside a VM, nor the machine's VMs and
  VM-socket listeners on a host. If the sandbox does not get that mode,
  nothing is run. The start line and the report (`vsock`) say what the
  sandbox got (tested).

playpen does not guard against:

- VM sockets on kernels before 7.0, which have no VSOCK mode: there the
  command reaches the hypervisor, the machine's VMs and VM-socket
  listeners, and the start line says so (`--hide /dev/vhost-vsock` at
  least keeps it from acting as a VM). Also VM sockets loaded only after
  the sandbox started, by root or as a dependency of a module the command
  loads, where playpen could not load them at the start;
- other non-IP socket families. playpen does not restrict which families
  the command creates. Before Linux 7.2 (measured on 7.1.4) this includes
  the Qualcomm IPC router (AF_QIPCRTR), whose ports every namespace shares.
  DESIGN.md ("Socket families") has what each family reaches, and what was
  not tested;
- kernel modules loaded by the command: creating a socket of a family
  whose module is not loaded makes the kernel load it, for any user. The
  module stays loaded. playpen loads `vsock` this way itself (see
  [Requirements](#requirements));
- a kernel exploit, or a bug in nftables, pasta or Landlock;
- processes started outside playpen;
- whatever the daemon behind a socket you exposed does for the command;
- without `--profile native`, the files the command can reach: it runs as
  you, with your files ([Confine a build to its own copy of the
  tree](#confine-a-build-to-its-own-copy-of-the-tree) is the exception);
  in either profile, host processes acting on files the command writes
  (a sync client watching your home directory, a print spooler);
- on kernels without Landlock ABI 9 (`--without-landlock`), host sockets
  outside `/run`, `/tmp`, `/var/tmp` and the runtime directory;
- the approved destination itself forwarding traffic elsewhere (an approved
  proxy is a way out to wherever that proxy goes);
- what is sent: playpen limits where packets go, not how many or what they
  contain (so it does not enforce a pass's ceilings). `--capture` records
  what was sent; it does not inspect or stop it;
- traffic to approved destinations before playpen [detects a
  revocation](#how-a-pass-backed-run-ends) (up to one check interval, or
  longer while playpen is stopped);
- a process that restores the pass file between two checks: any process
  outside playpen, and the command itself with `--pass-dir-writable` once
  the owner's edit saved a new file. With a read-only pass directory, the
  command can read the pass after such an edit, and the other files
  there. A pass directory moved away and back between two checks is not
  noticed;
- a report forged while playpen was killed: trust the report only together
  with playpen's own exit status.

## License

[MIT License](LICENSE).
