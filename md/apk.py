import urllib.request,tarfile,io,gzip,re,os,sys
R='https://dl-cdn.alpinelinux.org/alpine/v3.25/'
def get(u): return urllib.request.urlopen(u,timeout=60).read()
P={}; prov={}
for repo in ('main','community'):
    t=tarfile.open(fileobj=io.BytesIO(get(R+repo+'/x86_64/APKINDEX.tar.gz')),mode='r:gz')
    for b in t.extractfile('APKINDEX').read().decode().split('\n\n'):
        d=dict(l.split(':',1) for l in b.split('\n') if ':' in l)
        if 'P' not in d or d['P'] in P: continue
        d['r']=repo; P[d['P']]=d
        for x in d.get('p','').split(): prov.setdefault(re.split('[=<>~]',x)[0],d['P'])
want=sys.argv[1:]; done=[]
while want:
    w=re.split('[=<>~]',want.pop())[0]
    if w.startswith('!'): continue
    n=w if w in P else prov.get(w)
    if n is None: print('?',w); continue
    if n in done: continue
    done.append(n); want+=P[n].get('D','').split()
for n in done:
    f=f"{n}-{P[n]['V']}.apk"
    if not os.path.exists('apk/'+f): open('apk/'+f,'wb').write(get(R+P[n]['r']+'/x86_64/'+f))
print(len(done),sorted(P[n]['P']+'-'+P[n]['V'] for n in done))
