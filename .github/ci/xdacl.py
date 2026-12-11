"""Where old-client-design 11.3 says the hidden entries go.

keep BEFORE NOW AFTER: BEFORE is the whole ACL before an old client wrote,
NOW what the old port shows after, AFTER the whole ACL after; each a file of
nfs4_getfacl lines.  Prints "same" if AFTER is NOW with every hidden entry
of BEFORE put in front of entry number min(k, len(NOW)), k being how many
shown entries stood in front of it in BEFORE, or at the end where it
stood after all of them.
"""
import os, sys

def lines(path):
    return [l.strip() for l in open(path) if l.strip() and l[0] != '#']

def hidden(ace):
    return ace.split(':')[2] == 'OWNER_RIGHTS@'

def keep(before, now):
    # decisions 2026-12-11 (b): one after all the others goes after all.
    shown = len([a for a in before if not hidden(a)])
    slots = [[] for _ in range(len(now) + 1)]
    k = 0
    for ace in before:
        if hidden(ace):
            tail = k == shown and shown and os.environ.get('XO_LOCAL') != '1'
            slots[len(now) if tail else min(k, len(now))].append(ace)
        else:
            k += 1
    out = []
    for i, ace in enumerate(now):
        out += slots[i] + [ace]
    return out + slots[len(now)]

if sys.argv[1] == 'keep':
    before, now, after = (lines(p) for p in sys.argv[2:5])
    want = keep(before, now)
    if want == after:
        print('same')
    else:
        print('differs: want %s got %s' % (','.join(want), ','.join(after)))
