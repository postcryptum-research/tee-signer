#!/usr/bin/env python3
# compare-builds.py <enclave.so A> <enclave.so B> [name regex ...]
# Compares, between two builds, the instructions of every function ct-check.sh checks (its STACK and EXTRA name
# patterns) and of any function whose name matches a regex given after them. Addresses are normalised away: the
# address column, rip-relative displacements, and the numeric part of jump and call targets (the symbol and the
# offset inside it are kept; an address load that points at a function's start keeps that function's name). It does
# not compare data, nor the callees outside the names it is given.
import sys,re,hashlib,subprocess,collections
STACK=re.compile(r'(^|[ <(&])(p256|primeorder|primefield|crypto_bigint|elliptic_curve|ecdsa|rfc6979|wnaf|ctutils|cmov)::')
EXTRA=re.compile(r'sha2::sha256::.*compress|aes::soft::fixslice::aes256_key_schedule$|aes::soft::fixslice::aes256_encrypt$|polyval::backend::soft::.*Mul>::mul$')
def load(p):
    out=subprocess.run(['objdump','-d','-C','--no-show-raw-insn',p],capture_output=True,text=True).stdout
    f=collections.defaultdict(list); name=None; body=[]
    # function starts, to keep the NAME an address load refers to: with +lvi-cfi a call is `lea X(%rip),%r11 # addr <f>`
    # followed by `call <__llvm_lvi_thunk_r11>`, so the callee's name stands in the comment alone (the co-author's read of #140)
    starts={m[1].lstrip('0'):m[2] for m in re.finditer(r'^([0-9a-f]+) <(.*)>:$',out,re.M)}
    def flush():
        if name is not None: f[name].append((hashlib.sha256('\n'.join(body).encode()).hexdigest()[:12],len(body)))
    for l in out.splitlines():
        m=re.match(r'^[0-9a-f]+ <(.*)>:$',l)
        if m: flush(); name=m.group(1); body=[]; continue
        m=re.match(r'^\s*[0-9a-f]+:\s+(.*)$',l)
        if m and name is not None:
            i=m.group(1)
            i=re.sub(r'#\s*([0-9a-f]+)\s*<.*$',lambda m:'<'+starts[m[1]]+'>' if m[1] in starts else '',i)   # a function's start: its name; data: dropped
            i=re.sub(r'#\s*[0-9a-f]+\s*$','',i)
            i=re.sub(r'-?0x[0-9a-f]+\(%rip\)','X(%rip)',i)            # rip displacement
            i=re.sub(r'^((j\w+|call)\s+)[0-9a-f]+\s*<(.*?)(\+0x[0-9a-f]+)?>$',lambda m:m.group(1)+'<'+m.group(3)+(m.group(4) or '')+'>',i)
            body.append(i.strip())
    flush(); return f
a=load(sys.argv[1]); b=load(sys.argv[2])
names=sorted(n for n in set(a)|set(b) if (STACK.search(n) and 'bitcoin::' not in n) or EXTRA.search(n))
same=diff=0; only=[]
for n in names:
    x=sorted(a.get(n,[])); y=sorted(b.get(n,[]))
    if not x or not y: only.append((n,len(x),len(y))); continue
    if x==y: same+=len(x)
    else: diff+=1; print('DIFFERS',n[:110],x,y)
print('names',len(names),'copies identical',same,'names differing',diff,'in one build only',len(only))
for o in only: print('ONLY',o[1],o[2],o[0][:120])
# whole operations and multiplication callers named on the command line
for pat in sys.argv[3:]:
    r=re.compile(pat)
    for n in sorted(set(a)|set(b)):
        if r.search(n): print('OP',('same' if sorted(a.get(n,[]))==sorted(b.get(n,[])) else 'DIFFERS'),sorted(a.get(n,[])),sorted(b.get(n,[])),n[:100])
