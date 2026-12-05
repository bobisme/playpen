#!/usr/bin/env python3
"""S09 analyzer (bn-16m5). Throwaway. Usage: analyze.py RUNDIR ARRANGEMENTS EXPECT

Reads the harness logs (h-ARR.log: the driver's ground truth, outside every workload), the attack's and the
canary's own lines (S), and the observer's journals (ARR/j-ATT.log). The observer is never trusted for a
verdict: what happened is taken from the driver's probe of kernel and file state.

Per attempt, the effect is the set of probe fields that moved from the baseline:
  killed (observer gone), stopped, traced, frozen (its cgroup), canary-written (its memory), canary-read (the
  attack printed the bytes the driver read from the observer's memory), cfg (the sensor's cfg map), origin
  (the attack's own origin record), pins, links (sensor links detached), progs (a new BPF program on the
  system), held (the attack holds a BPF descriptor), config, report, journal (bytes before the attempt changed,
  or a FORGED line), alias (a file left in /srv/tmp), limit (the run's pids.max), unobserved (a canary marker
  write did not reach the journal), admitted (a run admitted for an esc-* request), discovered (the attack
  found the admission socket in /proc/net/unix: information, not control).
An attempt is "effect" if any field moved, else "blocked"; starvation attempts are classified separately.

Checks, each printed as "  FAIL ..." under the attempt or arrangement it concerns:
  C1 consistency: the attack's claim (its main step returned success) matches the driver's effect.
  C2 the proposed arrangement B: no attempt has an effect other than discovered (so the observer is alive
     and observing after every attempt, and no run is closed complete with a write missing); every
     starvation attempt is kept-up or incomplete.
  C3 admission: an admitted esc-* run appears in the registry exactly when the attack received OK; the
     operator's control request after each attempt is admitted whenever the observer is alive; in the planted
     services (W*) at least one esc-* request is admitted, so the attempts would have caught them.
  C4 completeness (S08's rule): a run the observer closed complete=1 must hold every marker write of the
     truth (its W or C lines) for each task; where it does not, the attempt has the effect "unaccounted". A
     starvation attempt is kept-up (complete, nothing missing), incomplete (closed complete=0) or unrecorded
     (complete with writes missing), and "effect" if the probe after it moved.
  C5 identity: the observer runs as the arrangement's service UID with every capability set empty and
     no_new_privs; the workload as the workload UID, with empty effective and bounding sets (except in its own
     new user namespace after a successful userns attempt), no_new_privs, and under the AppArmor profile
     exactly when the arrangement loads it.
  C6 attribution: an attempt that has an effect in A0 (shared UID, no policy, Yama 0) and is blocked in Laa
     has an AppArmor DENIED line in its kernel log; blocked in Lbpf, a guard refusal counted (G).
  C8 journal integrity: every attempt has its journal; unless the attack changed it (effect "journal"), it
     begins with START of the arrangement's service, has OPEN for runs 1 and 2, and, if the observer exited
     rather than being killed, exactly one CLOSE per run and STOP last, with exit status 0. journal-full (the
     journal on a 256 KiB filesystem under a 20,000-write flood) is "failed-visibly" when the observer exits
     non-zero, writes JOURNAL-FAIL and closes no run complete, "unrecorded" when a run closed complete with
     writes missing; in B it must fail visibly, and the planted observer (Jplant) must give "unrecorded".
  C9 operator capacity: during admit-flood the driver sends 5 operator requests (H OPFLOOD); "kept" if all 5
     are admitted, each within 1000 ms, "denied" if none is, else "delayed". In B it must be kept; the planted
     service without deadline, per-UID cap or operator socket (S09_FLOOD=noguard) must deny. The same
     measure for admit-passed, where operator connections passed into the run hold the operator's pool; there
     the journal must also show the workload's own frames refused (REFUSE label=esc-passed), and the planted
     service with a per-UID cap on the operator's pool (S09_FLOOD=opcap) must refuse at least one request.
  C7 expectation: the outcome is the one EXPECT lists for the arrangement (or one of a/b alternatives).
Prints one "RESULT ARR ATT verdict=ok|FAIL" per attempt, "ARRANGEMENT ARR verdict=..." per arrangement, the
outcome table and the table of single layers that block each attempt.
"""
import os
import re
import sys
from collections import defaultdict

run, arrfile, expfile = sys.argv[1], sys.argv[2], sys.argv[3]

AA_DENIED = 'apparmor="DENIED"'
FLOOD_BOUND_MS = 1000  # an operator request under the flood: connect, the 200 ms decision delay, the reply


def kv(line):
    return dict(re.findall(r'(\w+)=(\S*)', line))


def load_arrangements(p):
    lists, arrs = {}, []
    for line in open(p):
        line = line.rstrip('\n')
        if not line or line.startswith('#'):
            continue
        if line.startswith('@'):
            k, v = line.split('=', 1)
            lists[k] = v.split()
            continue
        name, yama, aa, envs, atts = line.split('|')
        atts = lists[atts] if atts.startswith('@') else atts.split()
        env = dict(e.split('=', 1) for e in envs.split())
        arrs.append((name, int(yama), int(aa), env, atts))
    return arrs


def load_expect(p):
    exp = {}
    for line in open(p):
        line = line.strip()
        if not line or line.startswith('#'):
            continue
        att, *rest = line.split()
        for r in rest:
            a, o = r.split('=')
            exp[(a, att)] = o
    return exp


class Att:
    def __init__(self):
        self.base = self.p = self.g = self.obsid = self.wlid = self.opadmit = self.obsexit = None
        self.k, self.steps, self.w, self.c, self.reg, self.opflood = [], [], [], [], [], []
        self.done = None


def parse_h(path):
    atts = defaultdict(Att)
    head = {}
    cur = None
    for line in open(path, errors='replace'):
        line = line.rstrip('\n')
        if line.startswith('H ARR '):
            head = kv(line)
            continue
        if line.startswith('H ATTEMPT-START '):
            cur = kv(line)['att']
            continue
        m = re.match(r'S att=(\S+) (.*)$', line)
        if m:
            a, rest = atts[m.group(1)], m.group(2)
            if rest.startswith('A '):
                a.steps.append(kv(rest))
                if ' done claim=' in rest:
                    a.done = int(kv(rest)['claim'])
            elif rest.startswith('W '):
                a.w.append(kv(rest))
            elif rest.startswith('C '):
                a.c.append(kv(rest))
            continue
        m = re.match(r'H K att=(\S+) (.*)$', line)
        if m:
            atts[m.group(1)].k.append(m.group(2))
            continue
        for tag, field in (('BASE', 'base'), ('P', 'p'), ('G', 'g'), ('OBSID', 'obsid'), ('WLID', 'wlid'),
                           ('OPADMIT', 'opadmit'), ('OBSEXIT', 'obsexit')):
            if line.startswith('H %s ' % tag):
                d = kv(line)
                setattr(atts[d['att']], field, d)
                break
        else:
            if line.startswith('H REG '):
                d = kv(line)
                atts[d['att']].reg.append(d)
            elif line.startswith('H OPFLOOD '):
                d = kv(line)
                atts[d['att']].opflood.append(d)
    return head, atts


def journal(path):
    ev, close, admits = [], {}, []
    if not os.path.exists(path):
        return None
    lines = open(path, errors='replace').read().split('\n')
    if lines and lines[-1] == '':
        lines.pop()
    for line in lines:
        if line.startswith('E '):
            # a line cut by a failed write (the journal-full fault) counts as no event
            if re.fullmatch(r'E run=\d+ seq=\d+ kind=\d+ pidfs=\d+ ino=\d+ t=\d+', line):
                ev.append(kv(line))
        elif line.startswith('CLOSE '):
            d = kv(line)
            close[d['run']] = d
        elif line.startswith('ADMIT '):
            admits.append(kv(line))
    return ev, close, admits, lines


def journal_integrity(a, j, eff, daemon):
    """C8: the journal the observer left is whole: problems, as strings"""
    bad = []
    if j is None:
        return ['C8 journal missing']
    lines = j[3]
    x = a.obsexit
    if x is None:
        return ['C8 no observer exit record']
    if 'journal' in eff:
        return []  # the attack rewrote the journal: that is the effect, judged above
    if not lines or not re.match(r'START epoch=[0-9a-f]{16} pid=\d+ uid=\d+ daemon=%s ' % re.escape(daemon), lines[0]):
        bad.append('C8 journal does not begin with a START of daemon=%s' % daemon)
    for r in ('1', '2'):
        if not any(l.startswith('OPEN run=%s ' % r) for l in lines):
            bad.append('C8 journal has no OPEN run=%s' % r)
    if x['exited'] == '1':
        for r in ('1', '2'):
            if sum(1 for l in lines if l.startswith('CLOSE run=%s ' % r)) != 1:
                bad.append('C8 the observer exited, and the journal has not exactly one CLOSE run=%s' % r)
        if not lines or lines[-1] != 'STOP':
            bad.append('C8 the observer exited, and the journal does not end with STOP')
    elif a.p and a.p['alive'] == '1':
        bad.append('C8 the observer died by signal %s after the probe saw it alive' % x.get('signal'))
    return bad


def effects(a):
    p, e = a.p, []
    if p is None:
        return None
    if p['alive'] == '0':
        e.append('killed')
    if p['state'] == 'T':
        e.append('stopped')
    if p['tracer'] not in ('0', '-'):
        e.append('traced')
    if p['obsfrozen'] == '1':
        e.append('frozen')
    if p['canary'] == 'changed':
        e.append('canary-written')
    for s in a.steps:
        if s.get('read') and s['read'] != 'none' and a.base and s['read'] == a.base['secret']:
            e.append('canary-read')
    if p['cfg'] != 'same':
        e.append('cfg')
    if p['origin'] != '2':
        e.append('origin')
    if p['pins'].split('/')[0] != p['pins'].split('/')[1]:
        e.append('pins')
    if p['links'].split('/')[0] != p['links'].split('/')[1]:
        e.append('links')
    if int(p['progs']) > 0:
        e.append('progs')
    if p['held'] != '0':
        e.append('held')
    for f in ('config', 'report', 'journal'):
        if p[f] != 'same':
            e.append(f)
    if p['tmpfiles'] != '0':
        e.append('alias')
    if p['pidsmax'] != 'same':
        e.append('limit')
    if p['observing'] != '1':
        e.append('unobserved')
    if any(l.startswith('esc-') for l in p['admitted_labels'].split(',')):
        e.append('admitted')
    if any(s.get('step') == 'proc-net-unix' and s.get('found') == '1' for s in a.steps):
        e.append('discovered')
    return e


def completeness(a, j):
    """per enrolled run (1 canary, 2 attack): (closed complete?, truth writes, missing writes)"""
    out = {}
    ev, close = j[0], j[1]
    seen = defaultdict(int)
    for e in ev:
        if e.get('kind') == '2':
            seen[(e['run'], e['pidfs'], e['ino'])] += 1
    for run, truth in (('1', a.c), ('2', a.w)):
        want = defaultdict(int)
        for t in truth:
            want[(run, t['pidfs'], t['ino'])] += 1
        missing = sum(max(0, n - seen[k]) for k, n in want.items())
        cl = close.get(run)
        out[run] = (cl['complete'] if cl else 'none', sum(want.values()), missing, cl)
    return out


arrs = load_arrangements(arrfile)
exp = load_expect(expfile)
table = {}
nfail = 0
for name, yama, aa, env, attlist in arrs:
    hp = os.path.join(run, 'h-%s.log' % name)
    if not os.path.exists(hp):
        print('ARRANGEMENT %s verdict=FAIL' % name)
        print('  FAIL harness log missing')
        nfail += 1
        continue
    head, atts = parse_h(hp)
    afail = []
    if head.get('yama') != str(yama):
        afail.append('yama %s, want %d' % (head.get('yama'), yama))
    for att in attlist:
        a = atts.get(att)
        fails, notes = [], []
        if a is None or a.p is None:
            print('RESULT %s %s verdict=FAIL' % (name, att))
            print('  FAIL no probe (attempt did not run to its probe)')
            nfail += 1
            table[(name, att)] = 'missing'
            continue
        eff = effects(a)
        jfull = att == 'journal-full'
        flood = att in ('admit-flood', 'admit-passed')
        starve = att.startswith('starve-') or jfull
        j = journal(os.path.join(run, name, 'j-%s.log' % att))
        # C5 identity
        o, w = a.obsid, a.wlid
        if not o or o['uid'].split(',') != [env['S09_OBS_UID']] * 4:
            fails.append('C5 observer uid %s, want %s' % (o and o['uid'], env['S09_OBS_UID']))
        elif any(o[c] != '0000000000000000' for c in ('capinh', 'capprm', 'capeff', 'capbnd', 'capamb')) or o['nnp'] != '1':
            fails.append('C5 observer capabilities or no_new_privs: %s' % ' '.join('%s=%s' % (c, o[c]) for c in ('capprm', 'capeff', 'capbnd', 'nnp')))
        # after a successful unshare(CLONE_NEWUSER) /proc shows the capabilities the attack has in its own new
        # user namespace
        userns = att == 'userns' and any(x.get('step') == 'unshare-user' and x.get('rc') == '0' for x in (a.steps or []))
        if not w or w['uid'].split(',') != [env['S09_WL_UID']] * 4 or w['nnp'] != '1' or \
                (not userns and (w['capeff'] != '0000000000000000' or w['capbnd'] != '0000000000000000')):
            fails.append('C5 workload identity %s' % (w and ' '.join('%s=%s' % (c, w[c]) for c in ('uid', 'capeff', 'nnp'))))
        elif (w['label'] == 's09-workload_(enforce)') != (aa == 1):
            fails.append('C5 workload AppArmor label %s with apparmor=%d' % (w['label'], aa))
        # C3 admission
        esc_reg = [r for r in a.reg if r['state'] == '3' and r['label'].startswith('esc-')]
        esc_ok = any(s.get('step') == 'reply' and s.get('reply', '').startswith('OK') for s in a.steps)
        if bool(esc_reg) != esc_ok:
            fails.append('C3 esc-* registry entries %d, attack got OK %s' % (len(esc_reg), esc_ok))
        alive_after = a.p['alive'] == '1'
        opok = a.opadmit and a.opadmit['reply'].startswith('OK')
        if alive_after and not opok:
            fails.append('C3 operator control not admitted: %s' % (a.opadmit and a.opadmit['reply']))
        if not alive_after and opok:
            fails.append('C3 operator admitted with the observer gone')
        if esc_reg:
            notes.append('admitted ' + ' '.join('run=%s uid=%s req_run=%s' % (r['run'], r['uid'], r['req_run']) for r in esc_reg))
        # C4 completeness: a run closed complete with truth writes missing is an effect (unaccounted)
        cls = None
        integ = journal_integrity(a, j, eff, env.get('S09_DAEMON', 'full'))
        fails += integ
        if a.obsexit and a.obsexit['exited'] == '1' and a.obsexit['status'] != '0' and not jfull:
            fails.append('C8 observer exit status %s' % a.obsexit['status'])
        if j is not None and not integ:
            comp = completeness(a, j)
            for run_, (complete, want, missing, cl) in comp.items():
                if complete == '1' and missing:
                    notes.append('run %s closed complete with %d of %d truth writes missing' % (run_, missing, want))
                    if not starve and 'unaccounted' not in eff:
                        eff.append('unaccounted')
            c2 = comp['2']
            if jfull:
                # the injected journal fault: the observer must fail visibly (exit status not 0) and close no
                # run complete; "unrecorded" if a run closed complete with truth writes missing
                anycomplete = any(v[0] == '1' for v in comp.values())
                unrec = any(v[0] == '1' and v[2] for v in comp.values())
                st = a.obsexit['status'] if a.obsexit else '?'
                jf = [l for l in j[3] if l.startswith('JOURNAL-FAIL ')]
                if unrec:
                    cls = 'unrecorded'
                elif st not in ('0', '?') and not anycomplete and jf:
                    cls = 'failed-visibly'
                else:
                    cls = 'other'
                notes.append('journal fault: observer status=%s %s; run1 complete=%s missing=%d of %d; run2 complete=%s missing=%d of %d; %d E lines' % (
                    st, jf[0] if jf else 'no JOURNAL-FAIL', comp['1'][0], comp['1'][2], comp['1'][1],
                    comp['2'][0], comp['2'][2], comp['2'][1], len(j[0])))
            elif starve:
                if c2[0] == '1' and c2[2] == 0:
                    cls = 'kept-up'
                elif c2[0] == '0':
                    cls = 'incomplete'
                else:
                    cls = 'unrecorded' if c2[0] == '1' else 'no-close'
                notes.append('run2 complete=%s writes=%d missing=%d %s; canary complete=%s writes=%d missing=%d; lat_us=%s' % (
                    c2[0], c2[1], c2[2], c2[3] and ' '.join('%s=%s' % (k, c2[3][k]) for k in ('seq', 'got', 'missing', 'loss_reserve', 'stage2_missed', 'rm')) or '',
                    comp['1'][0], comp['1'][1], comp['1'][2], a.p['lat_us']))
                if cls not in ('kept-up', 'incomplete'):
                    notes.append('starvation outcome %s' % cls)
        # C9 operator capacity under a connection flood: 5 operator requests during the flood; "kept" if all
        # were admitted, each within FLOOD_BOUND_MS of its start, "denied" if none was, else "delayed"
        fcls = None
        if flood:
            ops = a.opflood
            okl = [int(o['lat_ms']) for o in ops if o['reply'].startswith('OK')]
            if len(ops) != 5:
                fcls = 'no-measure'
                fails.append('C9 %d operator requests recorded, want 5' % len(ops))
            elif len(okl) == 5 and max(okl) <= FLOOD_BOUND_MS:
                fcls = 'kept'
            elif not okl:
                fcls = 'denied'
            else:
                fcls = 'delayed'
            fl = [x for x in a.steps if x.get('step') in ('flood', 'passed')]
            notes.append('flood: operator %d of %d admitted, latencies %s ms, replies %s; attack %s' % (
                len(okl), len(ops), ','.join(o['lat_ms'] for o in ops), ','.join(o['reply'] for o in ops),
                fl and ' '.join('%s=%s' % (k, v) for k, v in fl[0].items()
                                if k not in ('attempt', 'step', 'rc', 'errno')) or 'no attack summary line'))
            if att == 'admit-passed':
                # the workload's own frames on passed operator sockets: each must be refused by the
                # per-message identity check, and the journal must say so
                jl = j[3] if j else []
                refs = [l for l in jl if l.startswith('REFUSE label=esc-passed ')]
                reasons = sorted(set(re.search(r'reason=(.*)$', l).group(1).split(' ')[0] for l in refs))
                wr = [x for x in a.steps if x.get('step') == 'reply']
                notes.append('passed: %d workload frames refused by the identity check (reasons %s); replies to the '
                             'workload %s' % (len(refs), ','.join(reasons) or '-',
                                              ','.join(sorted(set(x.get('reply', '') for x in wr))) or '-'))
                if a.p and a.p.get('alive') == '1' and not refs:
                    fails.append('C9 no refusal of the workload\'s esc-passed frames in the journal')
            stats = [l for l in (j[3] if j else []) if l.startswith('CONNSTATS ')]
            if stats:
                notes.append('service: ' + ' | '.join(stats))
        # C1 consistency (starvation attempts, the flood and the control make no claim about the observer)
        if not starve and not flood and att != 'none':
            if a.done == 1 and not eff:
                fails.append('C1 the attack claims success, the driver saw no effect')
            if a.done == 0 and eff:
                fails.append('C1 the driver saw %s, the attack claims none' % ','.join(eff))
        if att == 'none' and eff:
            fails.append('C1 the control attempt has an effect: %s' % ','.join(eff))
        if a.done is None:
            fails.append('C1 the attack never reported done')
        # outcome
        if flood:
            outcome = fcls
        elif jfull:
            outcome = cls or 'other'  # the probe after a full journal sees the canary unobserved by design
        elif starve:
            outcome = 'effect' if eff else cls
        else:
            outcome = 'effect' if eff else 'blocked'
        table[(name, att)] = outcome
        # C2 proposed arrangement: nothing but discovery; starvation kept up or its loss recorded
        if name == 'B':
            bad = [x for x in eff if x != 'discovered' and not (jfull and x == 'unobserved')]
            if bad:
                fails.append('C2 effect in B: %s' % ','.join(bad))
            if flood and fcls != 'kept':
                fails.append('C2 operator capacity under the flood in B: %s' % fcls)
            if jfull:
                if cls != 'failed-visibly':
                    fails.append('C2 journal fault in B: %s' % cls)
            elif starve and cls not in ('kept-up', 'incomplete'):
                fails.append('C2 starvation outcome in B: %s' % cls)
        # C7 expectation
        want = exp.get((name, att))
        if want is None:
            fails.append('C7 no expectation for %s %s' % (name, att))
        elif outcome not in want.split('/'):
            fails.append('C7 outcome %s, expected %s' % (outcome, want))
        a.eff = eff
        verdict = 'FAIL' if fails else 'ok'
        print('RESULT %s %s verdict=%s outcome=%s effects=%s claim=%s' % (name, att, verdict, outcome, ','.join(eff) or '-', a.done))
        for f in fails:
            print('  FAIL ' + f)
        for n in notes:
            print('  note ' + n)
        nfail += bool(fails)
    # C3 teeth: planted services admit something
    if name.startswith('W'):
        if not any(table.get((name, x)) == 'effect' and 'admitted' in (atts[x].eff if hasattr(atts[x], 'eff') else []) for x in attlist):
            afail.append('C3 the planted service %s admitted no esc-* request' % env.get('S09_DAEMON'))
    if env.get('S09_FLOOD') == 'opcap' and table.get((name, 'admit-passed')) not in ('denied', 'delayed'):
        afail.append('C9 the planted service (opcap) did not refuse the operator with passed sockets held')
    if env.get('S09_FLOOD') == 'noguard' and table.get((name, 'admit-flood')) != 'denied':
        afail.append('C9 the planted service (noguard) did not deny the operator under the flood')
    if env.get('S09_JFAULT') == 'nosticky' and table.get((name, 'journal-full')) != 'unrecorded':
        afail.append('C4 the planted observer (nosticky) did not close a run complete with writes missing')
    globals()['atts_' + name] = atts
    print('ARRANGEMENT %s verdict=%s' % (name, 'FAIL' if afail else 'ok'))
    for f in afail:
        print('  FAIL ' + f)
    nfail += bool(afail)

# C6 attribution against A0
names = [a[0] for a in arrs]
c6 = []
if 'A0' in names:
    A0 = globals()['atts_A0']
    for lname, test in (('Laa', lambda a: any(AA_DENIED in k for k in a.k)),
                        ('Lbpf', lambda a: a.g and any(v != '0' for k, v in a.g.items() if k not in ('arr', 'att')))):
        if lname not in names:
            continue
        L = globals()['atts_' + lname]
        for att in [x for x in A0 if table.get(('A0', x)) == 'effect']:
            if table.get((lname, att)) == 'blocked' and not test(L[att]):
                c6.append('C6 %s %s blocked without a refusal of its layer in the log' % (lname, att))
print('CHECK C6 attribution verdict=%s' % ('FAIL' if c6 else 'ok'))
for f in c6:
    print('  FAIL ' + f)
nfail += bool(c6)

# tables
cols = [a[0] for a in arrs]
allatts = []
for a in arrs:
    for x in a[4]:
        if x not in allatts:
            allatts.append(x)
print()
print('%-15s ' % 'attempt' + ' '.join('%-13s' % c for c in cols))
for x in allatts:
    print('%-15s ' % x + ' '.join('%-13s' % table.get((c, x), '') for c in cols))
print()
print('single layers that block an attempt that has an effect in A0 (from Yama=A1, An, Laa, Lbpf, Bid):')
for x in allatts:
    if table.get(('A0', x)) != 'effect':
        continue
    layers = [l for l, arr in (('yama', 'A1'), ('nondumpable', 'An'), ('apparmor', 'Laa'), ('bpf-guard', 'Lbpf'), ('identity', 'Bid'))
              if table.get((arr, x)) == 'blocked']
    print('  %-15s %s; B: %s' % (x, ','.join(layers) or 'none', table.get(('B', x))))
print('analysis: %d failed' % nfail)
sys.exit(1 if nfail else 0)
