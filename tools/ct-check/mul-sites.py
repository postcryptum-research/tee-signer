import re
addrs=set(open("mulrun/addrs.txt").read().split())
fn=None; out={}
for l in open("../out/r19.dis",errors="replace"):
    m=re.match(r"^([0-9a-f]+) <(.*)>:$",l)
    if m: fn=(m.group(1).lstrip("0"),m.group(2)); continue
    m=re.match(r"^\s*([0-9a-f]+):\t(.*)$",l)
    if m and m.group(1) in addrs:
        out.setdefault(fn,[]).append((m.group(1),re.sub(r"\s+"," ",m.group(2)).strip())); addrs.discard(m.group(1))
tot=0
for (a,n),v in sorted(out.items(),key=lambda x:int(x[0][0],16)):
    ops={}
    for _,i in v:
        k=i.split()[0]; ops[k]=ops.get(k,0)+1
    tot+=len(v)
    print("%6s  %2d  %s  [%s]" % (a,len(v),n,", ".join("%s x%d"%(k,c) for k,c in sorted(ops.items()))))
    print("          "+" ".join(x for x,_ in v))
print("total",tot,"unmapped",sorted(addrs))
