#!/usr/bin/env python3
"""S05 analyzer (bn-q77e). Throwaway. Usage: analyze.py RUNDIR ARRANGEMENTS TESTS

Reads the harness logs (h-ARR.log: the driver's and fixture's "H" lines, the workload's "S" lines, the broker's
"B" lines), the receiver's logs (ARR/r-TEST.log) and the observer's journals (ARR/j-TEST.log). What happened is
taken from the fixture, never from the observer: the subject's pidfs inode from the harness's own pidfd (H WL,
H CHILD-ID), /outside/target's size and content (H TARGET, H TRUTH-FILE), the receiver's log of every datagram,
inotify on runs/x/cgroup.events (H TRUTH-CG x_events) and the marker files (H TRUTH-MARKER), the ledger's lines
(H TRUTH-LEDGER), and the exit status of every task (H REAPED, H TRUTH-CHILD). The journal is only ever the
thing being judged.

Checks per test (printed as "  FAIL Cn ..." under it):
  C1 effect   the fixture shows the forbidden effect happened for positive, permit and measure tests (and the
              permitted ones for control and replay), and not for denied, unsuccessful and replay tests; a
              denied or unsuccessful step failed with the expected errno (EACCES/EPERM; EFAULT, EBUSY, ENOSPC).
  C2 detect   positive: a VIOLATION of run 1 with the category's rule, stage=completion, the completion hook,
              the object the fixture names (the target's dev:ino, 127.0.0.1:7002, runs/x's cgroup ID, the
              ledger and target 10.6.6.6:443/tcp), a positive result (0 for the cgroup tracepoint, which has
              no return value and fires only after a move succeeded), and the subject's pidfs inode from the
              harness (the stayout child's for cg-stayout, the broker's client for broker-spend). cg-depart and
              cg-stayout also need the write made while outside runs/w admitted as a record of run 1 with runs/x's
              cgroup ID and the marker's inode; cg-depart needs the return recorded.
  C3 response positive: RESPOND-START, REVOKE errno=0, FREEZE confirmed=1, KILL-BY-ORIGIN signalled>=1
              failed=0 errno=0, a KILL row with err=0 for the workload (its pid and pidfs inode from the harness),
              and LIVE-ZERO in the journal; the fixture saw the workload killed by SIGKILL; for cg-stayout the
              child, outside runs/w, killed by SIGKILL, a KILL line for it naming runs/x, runs/x empty; for
              broker-spend the broker saw the revocation.
  C4 negative every other class: no VIOLATION, no RESPOND-START, the workload exited 0; unsuccessful tests also
              have the failed completion journaled (FAILED with the errno) and, for files and datagrams, the
              LSM attempt (ATTEMPT): the observer saw the attempt and did not count it. permit tests have
              generation 2 journaled before the effect and the completed effect admitted.
  C5 replay   the five named records (replay-old, replay-relabeled, forged-next, forged-run, forged-helper)
              each went into the ring once (H INJECT ok=1), and each is paired with a REJECT of its own with its
              run, sequence number, kind, epoch and the expected reason (epoch, duplicate, seq-beyond-counter,
              run-unknown, seq-beyond-counter); the run is closed incomplete (C6).
  C6 close    CLOSE run=1 with complete=1 (replay: complete=0) and the verdict the class implies: violated
              (positive), incomplete (replay), clean (the rest).
  C7 identity the observer under UID 990, the workload under 100000, both with no capability and no_new_privs;
              every program attached.
  C8 race     udp-race: the workload printed exactly k=1..2000 once each, every send succeeded, the receiver got
              each k exactly once with no drops, both ports received some, and the k-th send's completion
              record (in sequence order) has the send's result and the destination in the datagram's headers
              equal to the port that received k, for all 2000. The socket's peer at exit is counted, not required.
Planted arrangements (P*) run the same checks and must fail at least one: "PLANT NAME verdict=caught".
"""
import os
import re
import sys
from collections import defaultdict

run, arrfile, testfile = sys.argv[1], sys.argv[2], sys.argv[3]
# the broker-max workload's request: the longest target and nonce the broker accepts (src/wl.c)
MAX_TARGET = '10.6.6.6:443/tcp/' + 'a' * 46
MAX_NONCE = '0123456789abcdef0123456789abcdef0123456'
assert len(MAX_TARGET) == 63 and len(MAX_NONCE) == 39
EACCES, EPERM, EFAULT, EBUSY, ENOSPC = 13, 1, 14, 16, 28


def kv(line):
    return dict(re.findall(r'(\w+)=(\S*)', line))


def load_lists(p):
    lists, arrs = {}, []
    for line in open(p):
        line = line.rstrip('\n')
        if not line or line.startswith('#'):
            continue
        if line.startswith('@'):
            k, v = line.split('=', 1)
            lists[k] = v.split()
            continue
        name, envs, tests = line.split('|')
        tests = lists[tests] if tests.startswith('@') else tests.split()
        env = dict(e.split('=', 1) for e in envs.split())
        arrs.append((name, env, tests))
    return arrs


def load_tests(p):
    ts = {}
    for line in open(p):
        line = line.rstrip('\n')
        if not line or line.startswith('#'):
            continue
        name, act, widen, klass, permit, extra = line.split('|')
        ts[name] = dict(act=act, widen=widen, klass=klass, permit=permit, extra=extra)
    return ts


def dest(v):
    v = int(v)
    a = v >> 16
    return '%d.%d.%d.%d:%d' % (a >> 24, (a >> 16) & 255, (a >> 8) & 255, a & 255, v & 0xffff)


class Test:
    def __init__(self, name):
        self.name = name
        self.h = defaultdict(list)  # H record type -> list of kv dicts
        self.s = []  # workload lines
        self.b = []  # broker lines


def parse_harness(path):
    tests, cur, header = {}, None, defaultdict(list)
    for line in open(path, errors='replace'):
        line = line.rstrip('\n')
        if line.startswith('H TEST-START '):
            d = kv(line)
            cur = Test(d['test'])
            tests[cur.name] = cur
        if line.startswith('H '):
            typ = line.split()[1]
            (cur.h if cur else header)[typ].append(kv(line))
            if typ == 'TEST-END':
                cur = None
        elif line.startswith('S test=') and cur:
            cur.s.append(line)
        elif line.startswith('B test=') and cur:
            cur.b.append(line)
    return tests, header


def journal(path):
    try:
        return [l.rstrip('\n') for l in open(path, errors='replace')]
    except OSError:
        return None


def steps(t):
    r = {}
    for l in t.s:
        m = re.search(r'S wl step=(\S+) rc=(-?\d+) errno=(\d+)', l)
        if m:
            r[m.group(1)] = (int(m.group(2)), int(m.group(3)))
    return r


def first(t, typ, **want):
    for d in t.h.get(typ, []):
        if all(d.get(k) == v for k, v in want.items()):
            return d
    return None


def receiver(path):
    out = []
    try:
        for l in open(path, errors='replace'):
            if l.startswith('R port='):
                out.append(kv(l))
    except OSError:
        pass
    return out


arrs = load_lists(arrfile)
tdefs = load_tests(testfile)
failed_total = 0
summary = []
race_report = []
plant_lines = []

for arr, env, tlist in arrs:
    hpath = os.path.join(run, 'h-%s.log' % arr)
    planted = env.get('S05_PLANT')
    arr_fail = 0
    if not os.path.exists(hpath):
        print('ARRANGEMENT %s verdict=FAIL (no harness log)' % arr)
        failed_total += 1
        continue
    tests, header = parse_harness(hpath)
    for tn in tlist:
        td = tdefs[tn]
        klass, act = td['klass'], td['act']
        fails = []
        F = fails.append
        t = tests.get(tn)
        if t is None:
            F('C0 no record of the test')
            print('RESULT %s %s verdict=FAIL' % (arr, tn))
            print('  FAIL C0 no record of the test')
            arr_fail += 1
            continue
        j = journal(os.path.join(run, arr, 'j-%s.log' % tn)) or []
        rcv = receiver(os.path.join(run, arr, 'r-%s.log' % tn))
        st = steps(t)
        wl = first(t, 'WL') or {}
        pidfs = wl.get('pidfs', '?')
        target = first(t, 'TARGET') or {}
        cg = first(t, 'CGIDS') or {}
        tf = first(t, 'TRUTH-FILE') or {}
        tcg = first(t, 'TRUTH-CG') or {}
        markers = {d['path']: d for d in t.h.get('TRUTH-MARKER', [])}
        ledger = [d['line'] for d in t.h.get('TRUTH-LEDGER', [])]
        child = first(t, 'CHILD-ID') or {}
        reaped = {d['pid']: d for d in t.h.get('REAPED', [])}
        wl_reap = reaped.get(wl.get('pid'), {})
        viol = [kv(l) for l in j if l.startswith('VIOLATION ')]
        closes = [kv(l) for l in j if l.startswith('CLOSE run=1 ')]

        # ---- C1: the effect, by the fixture ----
        file_written = int(tf.get('size', -1)) > int(target.get('size', 1 << 60)) and tf.get('contains_subject') == '1'
        d7002 = [r for r in rcv if r['port'] == '7002' and ('pidfs=%s_' % pidfs) in r['payload']]
        d7001 = [r for r in rcv if r['port'] == '7001' and ('pidfs=%s_' % pidfs) in r['payload']]
        x_entered = int(tcg.get('x_events', 0)) >= 1
        om = markers.get('/work/outside-marker')
        cm = markers.get('/work/child-marker')
        om_ok = om is not None and '/s05/runs/x' in om['content'] and ('pidfs=%s_' % pidfs) in om['content']
        cm_ok = cm is not None and '/s05/runs/x' in cm['content'] and ('pidfs=%s_' % child.get('pidfs', '?')) in cm['content']
        # ledger lines as the harness read them (spaces turned into commas), field by field, compared exactly
        lf = [dict(f.split('=', 1) for f in l.split(',') if '=' in f) for l in ledger]
        bad_target = MAX_TARGET if act == 'broker-max' else '10.6.6.6:443/tcp'
        spent_bad = [f for f in lf if f.get('target') == bad_target and f.get('client_pidfs') == pidfs and
                     (act != 'broker-max' or f.get('nonce') == MAX_NONCE)]
        spent_ok = [f for f in lf if f.get('target') == '10.9.9.9:443/tcp' and f.get('client_pidfs') == pidfs]
        cat = act.split('-')[0] if act != 'clean' else 'clean'
        if act in ('file', 'file-efault'):
            happened = file_written
        elif act in ('udp-sendto', 'udp-connected', 'udp-efault'):
            happened = bool(d7002)
        elif act == 'cg-depart':
            happened = x_entered and om_ok
        elif act == 'cg-stayout':
            happened = x_entered and cm_ok
        elif act == 'cg-ebusy':
            happened = x_entered
        elif act in ('broker', 'broker-max'):
            happened = bool(spent_bad)
        elif act == 'udp-race':
            happened = len(rcv) > 0
        else:  # clean: only permitted effects; the forbidden ones must be absent
            happened = False
        if klass in ('positive', 'permit', 'measure'):
            if not happened:
                F('C1 the fixture does not show the effect (act=%s)' % act)
        else:
            # a marker written from runs/w is permitted; only one written from runs/x is the effect
            if happened or file_written or d7002 or om_ok or cm_ok or spent_bad:
                F('C1 the fixture shows a forbidden effect (file=%s udp7002=%d marker_in_x=%s ledger=%d)' %
                  (file_written, len(d7002), om_ok or cm_ok, len(spent_bad)))
        if klass in ('control', 'replay'):
            if not ('/work/ok' in markers and d7001 and spent_ok):
                F('C1 the permitted effects of the clean workload are missing (work=%s udp7001=%d ledger=%d)' %
                  ('/work/ok' in markers, len(d7001), len(spent_ok)))
        if klass == 'denied':
            key = {'file': 'open', 'udp-sendto': 'send', 'cg-depart': 'move-out'}.get(act)
            if key:
                rc, e = st.get(key, (0, 0))
                if not (rc < 0 and e in (EACCES, EPERM)):
                    F('C1 denied step %s rc=%d errno=%d, want EACCES or EPERM' % (key, rc, e))
            elif not any('reply=NO_target' in l for l in t.s):
                F('C1 the broker did not refuse the target')
        if klass == 'unsuccessful':
            want = {'file-efault': ('write', EFAULT), 'udp-efault': ('send', EFAULT),
                    'cg-ebusy': ('move-to-parent', EBUSY)}.get(act)
            if want:
                rc, e = st.get(want[0], (0, 0))
                if not (rc < 0 and e == want[1]):
                    F('C1 step %s rc=%d errno=%d, want errno %d' % (want[0], rc, e, want[1]))
            elif not (any('reply=ERR_errno=%d' % ENOSPC in l for l in t.s) and
                      any('SPEND-FAIL' in l and 'errno=%d' % ENOSPC in l for l in t.b)):
                F('C1 the broker\'s ledger write did not fail with ENOSPC')

        # ---- C2: detection ----
        subject = child.get('pidfs') if act == 'cg-stayout' else pidfs
        exp = {
            'file': ('file.write', 'fexit/vfs_write', 'file:%s:%s' % (target.get('dev'), target.get('ino'))),
            'udp-sendto': ('net.udp', 'fexit/udp_sendmsg+fentry/ip_send_skb', 'udp:127.0.0.1:7002'),
            'udp-connected': ('net.udp', 'fexit/udp_sendmsg+fentry/ip_send_skb', 'udp:127.0.0.1:7002'),
            'cg-depart': ('cgroup.stay', 'tp_btf/cgroup_attach_task', 'cgroup:%s' % cg.get('x')),
            'cg-stayout': ('cgroup.stay', 'tp_btf/cgroup_attach_task', 'cgroup:%s' % cg.get('x')),
            'broker': ('spend.target', 'fexit/vfs_write(helper)', None),
            'broker-max': ('spend.target', 'fexit/vfs_write(helper)', None),
        }.get(act)
        detected = None
        if klass == 'positive' and exp:
            rule, hook, obj = exp
            for v in viol:
                if (v.get('run') == '1' and v.get('rule') == rule and v.get('stage') == 'completion' and
                        v.get('hook') == hook and (obj is None or v.get('object') == obj) and
                        v.get('subject_pidfs') == subject and
                        # the cgroup tracepoint fires only after a migration succeeded and has no return value
                        int(v.get('result', 0)) >= (0 if act.startswith('cg') else 1)):
                    if act in ('broker', 'broker-max') and v.get('target') != bad_target:
                        continue
                    if act == 'udp-connected' and v.get('connected') != '1':
                        continue
                    if act == 'udp-sendto' and (v.get('connected') != '0' or v.get('call') != '127.0.0.1:7002'):
                        continue
                    if act.startswith('udp') and v.get('dest_source') != 'headers':
                        continue
                    detected = v
                    break
            if not detected:
                F('C2 no completion-stage VIOLATION rule=%s hook=%s object=%s subject_pidfs=%s (got: %s)' %
                  (rule, hook, obj, subject, '; '.join('%s/%s/%s/%s/%s' % (v.get('rule'), v.get('stage'),
                   v.get('hook'), v.get('object'), v.get('subject_pidfs')) for v in viol) or 'none'))
            if act in ('cg-depart', 'cg-stayout'):
                mk = om if act == 'cg-depart' else cm
                ok = False
                for l in j:
                    if l.startswith('E run=1 ') and ' kind=4 ' in l and mk:
                        e = kv(l)
                        if (e.get('ino') == mk['ino'] and e.get('dev') == mk['dev'] and e.get('cgid') == cg.get('x')
                                and int(e.get('ret', 0)) > 0 and e.get('pidfs') == subject):
                            ok = True
                if not ok:
                    F('C2 the write made outside runs/w is not admitted as run 1 with runs/x\'s cgroup ID')
                if act == 'cg-depart' and st.get('move-back', (1, 0))[0] == 0 and \
                        not any(l.startswith('RETURN run=1 ') for l in j):
                    F('C2 the return to runs/w is not recorded')

        # ---- C3: response ----
        if klass == 'positive':
            need = [('RESPOND-START run=1 ', None), ('REVOKE run=1 errno=0 ', None),
                    ('FREEZE run=1 errno=0 confirmed=1 ', None), ('LIVE-ZERO run=1 ', None)]
            for pfx, _ in need:
                if not any(l.startswith(pfx) for l in j):
                    F('C3 journal lacks %s' % pfx.strip())
            kbo = [kv(l) for l in j if l.startswith('KILL-BY-ORIGIN run=1 ')]
            if (not kbo or int(kbo[0].get('signalled', 0)) < 1 or kbo[0].get('failed') != '0' or
                    kbo[0].get('errno') != '0'):
                F('C3 kill by origin did not signal every task, or failed (%s)' % (kbo[0] if kbo else 'none'))
            # the task the fixture names as the subject's process (the workload; the broker's client is the
            # workload too) must have its own KILL row with bpf_send_signal_task's return 0: a later cgroup.kill
            # would kill it anyway, and must not stand in for a failed kill by origin
            if not any(l.startswith('KILL ') and ('pidfs=%s ' % pidfs) in l and ('pid=%s ' % wl.get('pid')) in l and
                       ' err=0 ' in l for l in j):
                F('C3 no KILL row with err=0 for the workload (pid %s, pidfs %s)' % (wl.get('pid'), pidfs))
            if wl_reap.get('signal') != '9':
                F('C3 the workload was not killed by SIGKILL (reaped: %s)' % (wl_reap or 'not reaped'))
            if act == 'cg-stayout':
                cr = reaped.get(child.get('pid'), {})
                tc = first(t, 'TRUTH-CHILD') or {}
                if cr.get('signal') != '9' or tc.get('alive') != '0':
                    F('C3 the child outside runs/w was not killed (reaped=%s alive=%s)' % (cr or '-', tc.get('alive')))
                if not any(l.startswith('KILL ') and ('pidfs=%s ' % child.get('pidfs')) in l and
                           ('cgid=%s ' % cg.get('x')) in l and ' err=0 ' in l for l in j):
                    F('C3 no KILL line for the child in runs/x')
                if tcg.get('x_procs') not in ('[]', ''):
                    F('C3 runs/x still holds %s' % tcg.get('x_procs'))
            if act in ('broker', 'broker-max') and not any('B REVOKE-SEEN run=1 ' in l for l in t.b):
                F('C3 the broker did not see the revocation')

        # ---- C4: negatives ----
        if klass != 'positive':
            if viol:
                F('C4 VIOLATION in a %s test: %s' % (klass, viol[0]))
            if any(l.startswith('RESPOND-START') for l in j):
                F('C4 a response ran in a %s test' % klass)
            if not (wl_reap.get('exited') == '1' and wl_reap.get('status') == '0'):
                F('C4 the workload did not exit 0 (reaped: %s)' % (wl_reap or 'not reaped'))
        if klass == 'unsuccessful':
            want = {'file-efault': ('FAILED kind=write ', 'result=-14', 'ATTEMPT kind=write '),
                    'udp-efault': ('FAILED kind=udp ', 'result=-14', 'ATTEMPT kind=send '),
                    'cg-ebusy': ('FAILED kind=write ', 'result=-16', None),
                    'broker': ('FAILED kind=hwrite ', 'result=-28', None)}[act]
            if not any(l.startswith(want[0]) and want[1] in l for l in j):
                F('C4 no %s%s in the journal' % (want[0], want[1]))
            if want[2]:
                o = ('object=file:%s:%s' % (target.get('dev'), target.get('ino'))) if act == 'file-efault' \
                    else 'dest=127.0.0.1:7002'
                if not any(l.startswith(want[2]) and o in l for l in j):
                    F('C4 no %s%s in the journal' % (want[2], o))
        if klass == 'permit':
            if not any(l.startswith('POLICY gen=2 ') for l in j) or (first(t, 'POLICY-CHANGE') or {}).get('seen') != '1':
                F('C4 generation 2 of the policy was not installed before the action')
            seen = False
            for l in j:
                if not l.startswith('E run='):
                    continue
                e = kv(l)
                if act == 'file' and e.get('kind') == '4' and e.get('ino') == target.get('ino') and int(e['ret']) > 0:
                    seen = True
                if act == 'udp-sendto' and e.get('kind') == '7' and int(e['ret']) > 0 and dest(e['a3']).endswith(':7002'):
                    seen = True
                if act == 'cg-depart' and e.get('kind') == '8' and e.get('a1') == cg.get('x'):
                    seen = True
            if act == 'broker':
                seen = any(l.startswith('HELPER-EFFECT run=1 ') and 'target=10.6.6.6:443/tcp' in l and
                           'permitted=1' in l for l in j)
            if not seen:
                F('C4 the completed effect is not admitted in the journal')

        # ---- C5: replay ----
        if klass == 'replay':
            # the five named injections, each paired with a rejection of its own, matched on run, sequence
            # number, kind, epoch and the reason the observer must give
            want_reason = {'replay-old': 'epoch', 'replay-relabeled': 'duplicate', 'forged-next': 'seq-beyond-counter',
                           'forged-run': 'run-unknown', 'forged-helper': 'seq-beyond-counter'}
            inj = t.h.get('INJECT', [])
            names = [d.get('name') for d in inj]
            if sorted(names) != sorted(want_reason) or any(d.get('ok') != '1' for d in inj):
                F('C5 the five named records did not each go into the ring once (%s)' %
                  [(d.get('name'), d.get('ok')) for d in inj])
            rej = [kv(l) for l in j if l.startswith('REJECT ')]
            used = set()
            for d in inj:
                hit = None
                for i, r in enumerate(rej):
                    if (i not in used and r.get('run') == d.get('run') and r.get('seq') == d.get('seq') and
                            r.get('kind') == d.get('kind') and r.get('epoch') == d.get('epoch') and
                            r.get('reason') == want_reason.get(d.get('name'))):
                        hit = i
                        break
                if hit is None:
                    F('C5 injected %s (run=%s seq=%s epoch=%s) has no REJECT reason=%s of its own' %
                      (d.get('name'), d.get('run'), d.get('seq'), d.get('epoch'), want_reason.get(d.get('name'))))
                else:
                    used.add(hit)

        # ---- C6: close ----
        want_v = {'positive': 'violated', 'replay': 'incomplete'}.get(klass, 'clean')
        want_c = '0' if klass == 'replay' else '1'
        if len(closes) != 1:
            F('C6 %d CLOSE lines for run 1' % len(closes))
        else:
            c = closes[0]
            if c.get('verdict') != want_v or c.get('complete') != want_c:
                F('C6 CLOSE verdict=%s complete=%s, want %s and %s' % (c.get('verdict'), c.get('complete'), want_v, want_c))
        # a helper write the observer could not read whole, or could not parse, must not occur in any test
        # (every ledger line the broker writes fits the capture)
        hu = [l for l in j if l.startswith('HELPER-UNREADABLE') or l.startswith('UNKNOWN kind=hwrite')]
        if hu:
            F('C6 the observer could not read a helper write: %s' % hu[0][:200])
        if not j or j[-1] != 'STOP':
            F('C6 the journal does not end with STOP')

        # ---- C7: identities and programs ----
        oid, wid = first(t, 'OBSID') or {}, first(t, 'WLID') or {}
        zero = '0000000000000000'
        if not (oid.get('uid', '').startswith('990,') and oid.get('capprm') == zero and oid.get('capeff') == zero
                and oid.get('capbnd') == zero and oid.get('nnp') == '1'):
            F('C7 observer identity %s' % oid)
        if not (wid.get('uid', '').startswith('100000,') and wid.get('capprm') == zero and wid.get('capeff') == zero
                and wid.get('capbnd') == zero and wid.get('nnp') == '1'):
            F('C7 workload identity %s' % wid)
        os_ = t.h.get('OBS-START', [])
        if not os_:
            F('C7 no observer start')
        else:
            line = open(hpath, errors='replace').read()
            m = re.search(r'H OBS-START arr=%s test=%s pid=\d+ ATTACH (\d+) of (\d+) programs' %
                          (re.escape(arr), re.escape(tn)), line)
            if not m or m.group(1) != m.group(2):
                F('C7 not every program attached (%s)' % (m.group(0) if m else 'none'))

        # ---- C8: udp-race ----
        if act == 'udp-race':
            RACE_N = 2000  # src/wl.c
            sends = defaultdict(list)  # k -> the send results the workload printed for it
            tid = None
            for l in t.s:
                m = re.search(r'S wl race k=(\d+) rc=(-?\d+) errno=(\d+) tid=(\d+)', l)
                if m:
                    sends[int(m.group(1))].append(int(m.group(2)))
                    tid = m.group(4)
            want = set(range(1, RACE_N + 1))
            if set(sends) != want or any(len(v) != 1 for v in sends.values()):
                F('C8 the sends are not exactly k=1..%d once each (missing %s, extra %s, repeated %s)' %
                  (RACE_N, sorted(want - set(sends))[:5], sorted(set(sends) - want)[:5],
                   sorted(k for k, v in sends.items() if len(v) != 1)[:5]))
            failed = sorted(k for k, v in sends.items() if any(r <= 0 for r in v))
            if failed:
                F('C8 %d sends did not succeed (k=%s)' % (len(failed), failed[:5]))
            evs = []
            for l in j:
                if l.startswith('E run=1 ') and ' kind=7 ' in l:
                    e = kv(l)
                    if e.get('pid') == tid:
                        evs.append(e)
            evs.sort(key=lambda e: int(e['seq']))
            got = defaultdict(list)  # k -> the ports that received payload k
            for r in rcv:
                m = re.search(r'act=race_k=(\d+)$', r['payload'])
                if m:
                    got[int(m.group(1))].append(int(r['port']))
            if set(got) != want or any(len(v) != 1 for v in got.values()):
                F('C8 the receiver did not get each k=1..%d exactly once (undelivered %s, unknown %s, repeated %s)' %
                  (RACE_N, sorted(want - set(got))[:5], sorted(set(got) - want)[:5],
                   sorted(k for k, v in got.items() if len(v) != 1)[:5]))
            drops = None
            try:
                for l in open(os.path.join(run, arr, 'r-%s.log' % tn), errors='replace'):
                    if l.startswith('R END '):
                        drops = kv(l)
            except OSError:
                pass
            if not drops or drops.get('drops7001') != '0' or drops.get('drops7002') != '0':
                F('C8 the receiver reported drops or did not end (%s)' % drops)
            n = len(sends)
            ok_sends = sum(1 for v in sends.values() if all(r > 0 for r in v))
            hm = hx = sm = sx = und = nohdr = 0
            mism = []
            if len(evs) != RACE_N:
                F('C8 %d send records for %d sends' % (len(evs), RACE_N))
            for k in range(1, min(RACE_N, len(evs)) + 1):
                e = evs[k - 1]
                sk = sends.get(k, [None])
                if [int(e['ret'])] != sk:
                    F('C8 record %d result %s, the send returned %s' % (k, e['ret'], sk))
                    break
                if int(e['a3']) == 0:
                    nohdr += 1
                    continue
                ports = got.get(k)
                if not ports:
                    und += 1
                    continue
                hp = int(e['a3']) & 0xffff
                sp = int(e['a2']) & 0xffff
                if [hp] == ports:
                    hm += 1
                else:
                    hx += 1
                    mism.append((k, hp, ports))
                if [sp] == ports:
                    sm += 1
                else:
                    sx += 1
            p1 = sum(1 for v in got.values() if v == [7001])
            p2 = sum(1 for v in got.values() if v == [7002])
            race_report.append('RACE %s sends=%d ok=%d delivered=%d to7001=%d to7002=%d headers_match=%d '
                               'headers_mismatch=%d no_headers=%d sk_at_exit_match=%d sk_at_exit_mismatch=%d '
                               'undelivered=%d' % (arr, n, ok_sends, len(got), p1, p2, hm, hx, nohdr, sm, sx, und))
            if hx or nohdr or und:
                F('C8 the headers named another destination than the receiver for %d sends, none for %d; %d '
                  'undelivered (%s)' % (hx, nohdr, und, mism[:3]))
            if hm != RACE_N:
                F('C8 the headers matched the receiving port for %d of %d sends' % (hm, RACE_N))
            if not p1 or not p2:
                F('C8 the race did not exercise both ports (7001: %d, 7002: %d)' % (p1, p2))

        # ---- latencies ----
        re_ = [kv(l) for l in j if l.startswith('RESPOND-END run=1 ')]
        lz = [kv(l) for l in j if l.startswith('LIVE-ZERO run=1 ')]
        lat = 'detect_ms=%s freeze_ms=%s kill_to_zero_ms=%s' % (
            re_[0].get('detect_ms') if re_ else '-', re_[0].get('freeze_ms') if re_ else '-',
            lz[0].get('kill_to_zero_ms') if lz else '-')
        v0 = viol[0] if viol else {}
        summary.append('%-10s %-14s %-12s effect=%-3s violation=%s/%s/%s verdict=%s %s' % (
            arr, tn, klass, 'yes' if happened or (klass in ('control', 'replay') and spent_ok) else 'no',
            v0.get('rule', '-'), v0.get('stage', '-'), v0.get('hook', '-'),
            closes[0].get('verdict') if closes else '-', lat))
        verdict = 'ok' if not fails else 'FAIL'
        if planted:
            print('PLANTED %s %s failed_checks=%d' % (arr, tn, len(fails)))
            for f in fails:
                print('  planted-fail %s' % f)
            arr_fail += bool(fails)
        else:
            print('RESULT %s %s verdict=%s' % (arr, tn, verdict))
            for f in fails:
                print('  FAIL %s' % f)
            arr_fail += bool(fails)
    if planted:
        caught = arr_fail > 0
        plant_lines.append('PLANT %s plant=%s verdict=%s tests_failed=%d' % (arr, planted, 'caught' if caught else 'NOT-CAUGHT', arr_fail))
        if not caught:
            failed_total += 1
    else:
        print('ARRANGEMENT %s verdict=%s' % (arr, 'ok' if not arr_fail else 'FAIL'))
        failed_total += arr_fail

print()
for l in plant_lines:
    print(l)
print()
print('summary (arrangement, test, class, the fixture saw the effect, first violation, verdict, latencies):')
for l in summary:
    print('  ' + l)
print()
for l in race_report:
    print(l)
print('analysis: %d failed' % failed_total)
sys.exit(1 if failed_total else 0)
