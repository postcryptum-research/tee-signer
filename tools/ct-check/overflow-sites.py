#!/usr/bin/env python3
"""Find the compiler's arithmetic-overflow checks in a disassembly (objdump -d -C --no-show-raw-insn).

This project builds with `overflow-checks = true`, so the libraries' own `+`, `-`, `*`, `<<` carry a conditional
jump to a block that calls `core::panicking::panic_const::panic_const_<op>_overflow`. Such a jump is never taken
unless the library's arithmetic is wrong (and then the enclave aborts), but a symbolic tool must PROVE that, and for
a carry out of a 64x64 multiplication chain it runs out of time. ct-check.sh therefore ASSUMES, at each such jump,
that it is not taken, and prints the list, so the assumption is on the record site by site.

Output, one line per site:  <jump address> <flag condition that means "not taken"> <panic kind> <function>
A jump whose mnemonic is not in the table is printed with `?` and makes the caller stop: nothing is assumed silently.
"""
import re, sys

NOT_TAKEN = {  # mnemonic -> the condition under which the jump is NOT taken, in BINSEC's flag names
    "jb": "CF = 0", "jc": "CF = 0", "jnae": "CF = 0",
    "jae": "CF = 1", "jnb": "CF = 1", "jnc": "CF = 1",
    "jo": "OF = 0", "jno": "OF = 1",
    "je": "ZF = 0", "jz": "ZF = 0", "jne": "ZF = 1", "jnz": "ZF = 1",
    "js": "SF = 0", "jns": "SF = 1",
    "ja": "(CF = 1) || (ZF = 1)", "jbe": "(CF = 0) && (ZF = 0)",
    "jl": "SF = OF", "jge": "SF <> OF",
}
insn = re.compile(r"^\s*([0-9a-f]+):\s+(\S+)\s*(.*)$")
func = re.compile(r"^[0-9a-f]+ <(.*)>:$")
panic = re.compile(r"panic_const::panic_const_(\w+_overflow)")
lines, cur = [], ""
for raw in open(sys.argv[1], errors="replace"):
    raw = raw.rstrip("\n")
    m = func.match(raw)
    if m:
        cur = m.group(1); continue
    m = insn.match(raw)
    if m:
        lines.append((int(m.group(1), 16), m.group(2), m.group(3), cur))
index = {a: i for i, (a, _, _, _) in enumerate(lines)}

def stub_kind(addr):
    """the block at addr is a panic stub if, before any jump or return, it references an overflow panic"""
    i = index.get(addr)
    if i is None:
        return None
    for a, mn, ops, _ in lines[i:i + 4]:
        p = panic.search(ops)
        if p:
            return p.group(1)
        if mn.startswith("j") or mn.startswith("ret"):
            return None
    return None

if len(sys.argv) > 2 and sys.argv[2] == "--declass":
    # the library's one sanctioned way from a constant-time flag to a branch: `subtle::black_box(flag)` and then a
    # conditional jump on its result (CtOption -> Option/Result). Print those jumps: <address> <function>.
    for i, (a, mn, ops, fn) in enumerate(lines):
        if "<subtle::black_box>" not in ops:
            continue
        for a2, mn2, ops2, fn2 in lines[i + 1:i + 7]:
            if mn2.startswith("j") and mn2 not in ("jmp", "jmpq"):
                print(f"{a2:x}\t{fn2}")
                break
            if mn2.startswith("ret") or mn2 in ("jmp", "jmpq"):
                break
    sys.exit(0)

bad = 0
for a, mn, ops, fn in lines:
    if not mn.startswith("j") or mn in ("jmp", "jmpq"):
        continue
    t = re.match(r"([0-9a-f]+)\b", ops)
    if not t:
        continue
    k = stub_kind(int(t.group(1), 16))
    if not k:
        continue
    cond = NOT_TAKEN.get(mn, "?")
    bad |= cond == "?"
    print(f"{a:x}\t{cond}\t{k}\t{fn}")
sys.exit(4 if bad else 0)
