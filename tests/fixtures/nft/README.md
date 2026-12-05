# nftables table readbacks

Recorded on Linux 7.2.8-arch1-2 with nftables 1.1.7 (JSON schema 1).
All ten were recorded again on 2026-11-25, when the per-address sets
`dropaddr4` and `dropaddr6` and their two rules were added; the
commands below are the ones used.
Playpen's generated rules were loaded into disposable unprivileged user
and network namespaces with `unshare -Urn`. Only documentation addresses
were granted. The JSON was reformatted without changing its values.

```sh
playpen rules > empty.nft
playpen rules --allow 192.0.2.0/30:8000-8002/tcp \
    --allow 192.0.2.4/32:53/udp --allow '[2001:db8::/124]:80/udp' > nonempty.nft
playpen rules --allow 192.0.2.0/28:444/tcp --allow 192.0.2.6/31:445/udp \
    --allow 192.0.2.4/30:443/tcp --allow '[2001:db8::1]:1024/tcp' > edges.nft
playpen rules --allow 192.0.2.0/30:8000-8002/tcp --until 2026-12-01T12:34:56Z > until.nft
playpen rules --allow 192.0.2.0/30:8000-8002/tcp --allow 192.0.2.4/32:53/udp \
    --allow '[2001:db8::/124]:80/udp' --report-contacts > contacts.nft
playpen rules --allow 192.0.2.0/30:8000-8002/tcp --until 2026-12-01T12:34:56Z \
    --on-drop cut > on-drop.nft
playpen rules --allow 192.0.2.0/30:8000-8002/tcp --allow 192.0.2.4/32:53/udp \
    --allow '[2001:db8::/124]:80/udp' --report-contacts --on-drop stop > contacts-on-drop.nft
list='nft -f "$1" && TZ=UTC0 nft --json list table inet playpen'
unshare -Urn sh -c "$list" _ edges.nft
unshare -Urn sh -c "$list" _ empty.nft
unshare -Urn sh -c "$list" _ nonempty.nft
unshare -Urn sh -c "$list" _ until.nft
unshare -Urn sh -c "$list" _ contacts.nft
unshare -Urn sh -c 'nft -f "$1" && TZ=UTC0 nft --numeric --json list table inet playpen' _ nonempty.nft
unshare -Urn sh -c 'nft -f "$1" && TZ=Asia/Kolkata nft --json list table inet playpen' _ until.nft
unshare -Urn sh -c "$list" _ on-drop.nft
unshare -Urn sh -c 'nft -f "$1" && TZ=UTC0 nft --numeric --json list table inet playpen' _ on-drop.nft
unshare -Urn sh -c "$list" _ contacts-on-drop.nft
```

The last one is `until-kolkata.json`. `nft --json` prints `meta time` as a
date without an offset (`"2026-12-01 12:34:56"`), in the local time zone of
the `nft` process, with or without `--numeric`. Playpen lists the table with
`TZ=UTC0` and reads that date as UTC. The Kolkata dump names another moment
(`"2026-12-01 18:04:56"`) and is refused.

The two before the last are `on-drop.json` and `on-drop-numeric.json`. With
`--on-drop` the refusal path adds the mark 0 to the `cut` set before the
`dropped` counter (`{"set": {"op": "add", "elem": 0, "set": "@cut"}}`, the
same in both spellings) and ends with `drop` instead of the reject. The
`cut` set is declared with `size 65535`, the size nft gives a set that a
rule adds to when none is declared, so the readback has `"size": 65535`
with either.

The comparator accepts the following expression vocabulary from these dumps.
It checks connection state, interface, IP destination and prefix, IPv6 hop
limit and ICMP type, transport protocol and inclusive ports, the packet
mark against the `cut` set, the time, the four dynamic additions to the
drop sets, the two to the per-address sets `dropaddr4` and `dropaddr6`
(printed without their `meta nfproto` matches), the two to the `seen` sets, the four to the `answered` and `reset` sets and, with `--on-drop`, the addition
of the mark 0 to the `cut` set, the named counters, and accept, drop,
`goto contacted` and ICMPx reject verdicts. Named and
numeric spellings from the recorded dumps are equivalent, as are anonymous
set member permutations and textual IP address spellings. Rule order and
expression order are checked. Handles, counter values and the elements of
the dynamic drop sets and per-address sets vary at runtime. The `cut`, `seen4`, `seen6`, `answered4`, `answered6`, `reset4` and `reset6` sets
must be empty. Unknown material objects and expressions are refused.

Startup qualification used Playpen's normal `run` path on the same host
with pasta 2026_09_25.df90211. A temporary forwarding adapter captured the
real `nft` JSON at startup and teardown. Both `run --no-network -- true`
and `run --allow 192.0.2.1:8000-8002/tcp -- true` succeeded. With the
`cut` rule and the two additions to the per-address sets added since, the readbacks have 14 and 15 output rules
respectively, with four input rules and an empty forward chain; an end
time adds one rule to each of the two chains. The integration suite separately checks rejection of
a failing load, an empty readback and a narrower reported range. The
narrower-readback adapter delegates the real load unchanged.

`contacts.json` is the `nonempty.json` approval with `--report-contacts`,
recorded on the same host with nftables 1.1.7. It differs from
`nonempty.json` only in the `contacted` counter, the `seen4`, `seen6`,
`answered4`, `answered6`, `reset4` and `reset6` sets, the regular
`contacted` chain with its four rules, four rules in the input chain
before `ct state established,related accept` (the records of replies), and
`goto contacted` in place of `accept` in the three grant rules. nft prints
the two additions in that chain without their `meta nfproto` matches. In
the input chain it prints `ct state established` as the string
`"established"` (a list for two states, `2` with `--numeric`), the reset
rule as `tcp flags & rst == rst` with `th sport` printed as `tcp sport`, and
the `rst` flag as `4` with `--numeric`; the comparator reads these.

`contacts-on-drop.json` is the `contacts.json` approval with `--on-drop`
as well (`cut` and `stop` render the same table). It differs from
`contacts.json` only in the size of the `cut` set, the addition to it
before the `dropped` counter, and `drop` in place of the reject: the two
options change separate parts of the table.

`forward.json` and `forward-numeric.json` are the forward gate
(`ruleset::render_forward`, bn-1vnc) for TAP `tap0`, uplink `up0` and the
approval `198.51.100.7:8000/tcp`, `192.0.2.0/30:8000-8002/udp`,
`192.0.2.4/30:53/udp`, `[2001:db8::7]:8000/tcp` ending
2026-12-01T12:34:56Z. They were recorded again on 2026-12-05, when the
accept of established traffic by state alone was replaced by the IPv6
refusal and one reply rule per grant, on Linux 7.3.6-arch1-2 with
nftables 1.1.7, loaded with `nft -f` and listed with
`TZ=UTC0 nft --json list table inet playpen` (and `--numeric`) in
`unshare -Urn`, one record per line. The IPv6 grant has no rule and no
counter. nft prints `meta nfproto ipv6` as `"ipv6"` (`10` with
`--numeric`); `ct protocol tcp` as `{"ct": {"key": "protocol"}}` with
`"tcp"` (`6`), and `ct original ip daddr` and `ct original proto-dst` with
`"dir": "original"`; the output chain's `icmp type
destination-unreachable` by name (`3` with `--numeric`) and `icmp code
admin-prohibited` as `13` in both; the masquerade as
`{"masquerade": null}`; and the NAT chain with `"prio": 100`. It prints
the rules that add to the drop sets without their `meta nfproto` matches,
as in the output chain. The comparator reads these.
`tests/forward_gate.rs` loads the gate for random approvals the same way.
