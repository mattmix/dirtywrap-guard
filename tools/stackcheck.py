#!/usr/bin/env python3
"""Approximate the BPF verifier's stack-initialization tracking.

Reads the eBPF ELF object directly (no objdump: distro binutils may lack the
BPF target), decodes the program section's instructions, and propagates
"which bytes of the stack frame have been written" along every path. For
every helper that reads indirectly through a pointer (bpf_ringbuf_output) we
report whether the whole read window was written on every incoming path.

The verifier rejects the program otherwise with:
    invalid indirect read from stack R2 off -64+41 size 48

Struct padding is the classic offender: LLVM does not reliably materialize
stores for implicit padding (it varies with surrounding codegen!), so pass
the padding as an explicit, written field.

Usage:
    stackcheck.py [path/to/libdirtywrap_guard_ebpf.so]   # analyze the object
    stackcheck.py --selftest                             # test this tool
Exit 0 = every indirect-read window is fully initialized on every path.

Model notes / deliberate approximations:
  * Only writes through a register we can tie to the frame pointer (r10)
    count; windows we cannot resolve are reported as UNRESOLVED (failure).
  * bpf-to-bpf subprogram calls (the memset/memcpy LLVM emits) are modeled
    at the call site from (r1=dst, r2=src-or-value, r3=len); a memcpy only
    marks bytes whose source is already initialized.
  * Branch conditions are ignored (both successors get the same state):
    registers are only ever killed, never refined, so this stays sound.
"""
import collections
import struct
import sys

SEC = 'lsm/socket_setsockopt'
FP = 'fp'
R = ['r%d' % i for i in range(11)]
CAP = 200                     # per-block path cap; program is small
RINGBUF_OUTPUT, GET_COMM = 130, 16

# --- eBPF instruction encoding (linux/bpf.h, stable ABI) --------------------
LD, LDX, ST, STX, ALU, JMP, JMP32, ALU64 = range(8)
O_MOV_K64, O_MOV_X64 = 0xb7, 0xbf
O_ADD_K64 = 0x07
O_LDDW = 0x18
O_EXIT = 0x95
O_CALL = 0x85
O_JA = 0x05
BPF_MEM, BPF_XADD = 0x60, 0xC0    # memory-mode encodings (bits 5-7)
WIDTH = {0: 4, 1: 2, 2: 1, 3: 8}  # BPF_W/H/B/DW -> byte width


def read_text_section(obj_path, want):
    """Parse enough ELF64 to return (endian, bytes) of section `want`."""
    data = open(obj_path, 'rb').read()
    if data[:4] != b'\x7fELF':
        sys.exit(f'{obj_path}: not an ELF file')
    if data[4] != 2:
        sys.exit('only ELF64 supported')
    endian = '<' if data[5] == 1 else '>'
    e_shoff, = struct.unpack_from(endian + 'Q', data, 0x28)
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(endian + 'HHH', data, 0x3a)
    shstr_off, = struct.unpack_from(endian + 'Q', data,
                                    e_shoff + e_shstrndx * e_shentsize + 0x18)
    for i in range(e_shnum):
        hdr = e_shoff + i * e_shentsize
        name_off, = struct.unpack_from(endian + 'I', data, hdr)
        end = data.index(b'\0', shstr_off + name_off)
        if data[shstr_off + name_off:end].decode() != want:
            continue
        sh_type, = struct.unpack_from(endian + 'I', data, hdr + 4)
        sh_off, sh_size = struct.unpack_from(endian + 'QQ', data, hdr + 0x18)
        if sh_type != 1:                      # SHT_PROGBITS
            sys.exit(f'section {want} is not PROGBITS')
        return endian, data[sh_off:sh_off + sh_size]
    sys.exit(f'section {want} not found in {obj_path}')


def decode(blob, endian):
    """8-byte instructions -> {pc: (code, dst, src, off, imm)}; lddw pads None."""
    insns = {}
    for pc in range(len(blob) // 8):
        code, regs, off, imm = struct.unpack_from(endian + 'BBhi', blob, pc * 8)
        insns[pc] = (code, regs & 0xF, regs >> 4, off, imm)
        if code == O_LDDW:
            insns[pc + 1] = None              # second word: address immediate
    while insns and insns[max(insns)] is None:
        del insns[max(insns)]
    if not insns:
        sys.exit('no instructions decoded')
    return insns


def analyze(insns):
    """Forward dataflow of written stack bytes; returns ringbuf-output checks
    as a list of (pc, window_base_or_None, window_len_or_None, init_set)."""
    n = max(insns) + 1
    checks = []

    def norm(regs, init):
        return (tuple(regs.get(r) for r in R), frozenset(init))

    def transfer(pc, st):
        entry = insns.get(pc)
        if entry is None:
            return st                          # lddw high word
        code, dst, src, off, imm = entry
        regs, init = dict(zip(R, st[0])), set(st[1])
        cls, mode = code & 7, code & 0xE0
        size = WIDTH.get((code >> 3) & 3, 4)

        def foff(idx):
            v = regs.get('r%d' % idx)
            return v[1] if v and v[0] == FP else None

        def clen(idx):
            v = regs.get('r%d' % idx)
            return v[1] if v and v[0] == 'c' and isinstance(v[1], int) else None

        def mark(base, width):
            if base is not None and width:
                init.update(range(base, base + width))

        if cls == STX and mode in (BPF_MEM, BPF_XADD):     # store reg/atomic
            base = foff(dst)
            mark(None if base is None else base + off, size)
        elif cls == ST and mode == BPF_MEM:                # store imm
            base = foff(dst)
            mark(None if base is None else base + off, size)
        elif code == O_MOV_K64:
            regs['r%d' % dst] = ('c', imm)
        elif code == O_MOV_X64:
            regs['r%d' % dst] = regs.get('r%d' % src)
        elif code == O_ADD_K64:
            v = regs.get('r%d' % dst)
            if v and v[0] == FP:
                regs['r%d' % dst] = (FP, v[1] + imm)
            elif v and v[0] == 'c' and isinstance(v[1], int):
                regs['r%d' % dst] = ('c', v[1] + imm)
            else:
                regs['r%d' % dst] = None
        elif code == O_LDDW:
            regs['r%d' % dst] = ('c', 'imm')               # map ptr: never a stack ptr
        elif code == O_CALL:
            if src == 1:                                   # bpf-to-bpf memset/memcpy
                dl, dbase, sbase = clen(3), foff(1), foff(2)
                sreg = regs.get('r2')
                if dl and dbase is not None:
                    if sreg and sreg[0] == 'c':            # memset: r2 is a value
                        mark(dbase, dl)
                    elif sbase is not None:                # memcpy: only copy written src
                        for i in range(dl):
                            if sbase + i in init:
                                mark(dbase + i, 1)
            elif imm == GET_COMM:
                mark(foff(1), 16)
            elif imm == RINGBUF_OUTPUT:
                checks.append((pc, foff(2), clen(3), frozenset(init)))
            for r in ('r0', 'r1', 'r2', 'r3', 'r4', 'r5'):
                regs[r] = None                             # caller-saved
        elif cls in (ALU, ALU64):
            regs['r%d' % dst] = None                       # untracked arithmetic
        elif cls in (LDX, LD):
            regs['r%d' % dst] = None
        return norm(regs, init)

    start = norm({'r10': (FP, 0)}, set())
    pending = collections.deque([(0, start)])
    seen = collections.defaultdict(list)
    while pending:
        pc, st = pending.popleft()
        if st in seen[pc] or len(seen[pc]) >= CAP:
            continue
        seen[pc].append(st)
        nxt = transfer(pc, st)
        entry = insns.get(pc)
        if entry is None:
            pending.append((pc + 1, nxt))
            continue
        code, dst, src, off, imm = entry
        if code == O_EXIT:
            continue
        if code == O_JA:
            if 0 <= pc + 1 + off < n:
                pending.append((pc + 1 + off, nxt))
            continue
        is_call = code == O_CALL
        if not is_call and (code & 7) in (JMP, JMP32):     # conditional jump
            if 0 <= pc + 1 + off < n:
                pending.append((pc + 1 + off, nxt))
            pending.append((pc + 1, nxt))
            continue
        nxt_pc = pc + (2 if code == O_LDDW else 1)
        if nxt_pc < n:
            pending.append((nxt_pc, nxt))
    return checks


def report(checks):
    def fmt(x):
        return 'fp%+d' % x
    bad = 0
    for pc, base, ln, init in checks:
        if base is None or ln is None:
            print(f'  insn {pc} (byte {pc*8:#x}): UNRESOLVED read window')
            bad += 1
            continue
        missing = [b for b in range(base, base + ln) if b not in init]
        bad += bool(missing)
        verdict = 'all %d bytes initialized' % ln if not missing else \
            'UNINIT ' + ','.join(fmt(m) for m in missing)
        print(f'  ringbuf_output insn {pc} (byte {pc*8:#x}) reads '
              f'{fmt(base)}..{fmt(base+ln)} ({ln}B): {verdict}')
    print(f'{len(checks)} indirect-read site(s): ' +
          ('PASS' if not bad else f'FAIL ({bad})'))
    return bad


# --- selftest: hand-assembled programs to prove the analyzer is sensitive ---

def ins(code, dst=0, src=0, off=0, imm=0):
    return struct.pack('<BBhi', code, (src << 4) | dst, off, imm)


def _prog(write_len, use_memcpy=False):
    """Set r6 = fp-80, fill `write_len` bytes at r6 with memset (r2 = value)
    or memcpy (r2 = fp, an area never written), then
    ringbuf_output(EVENTS, fp-80, 48)."""
    fill_src = (lambda: ins(O_MOV_X64, dst=2, src=10)          # r2 = fp (uninit)
                if use_memcpy else ins(O_MOV_K64, dst=2, imm=0))
    p = [
        ins(O_MOV_X64, dst=6, src=10),                          # r6 = fp
        ins(O_ADD_K64, dst=6, imm=-80),                         # r6 = fp-80
        ins(O_MOV_X64, dst=1, src=6),                           # r1 = dst
        fill_src(),
        ins(O_MOV_K64, dst=3, imm=write_len),                   # r3 = len
        ins(O_CALL, src=1, imm=-1),                             # memset/memcpy
        ins(O_MOV_X64, dst=2, src=6),                           # r2 = fp-80
        ins(O_MOV_K64, dst=3, imm=48),                          # window 48B
        ins(O_CALL, imm=RINGBUF_OUTPUT),
        ins(O_MOV_K64, dst=0, imm=0),
        ins(O_EXIT),
    ]
    return decode(b''.join(p), '<')


def selftest():
    ok = True

    checks = analyze(_prog(48))                       # full write -> pass
    c = checks[-1]
    ok &= len(checks) == 1 and c[1] == -80 and c[2] == 48 and report(checks) == 0
    print('selftest: full memset window:', 'ok' if ok else 'FAILED')

    checks = analyze(_prog(40))                       # short memset -> must fail
    got = set(range(-80, -32)) - checks[-1][3]
    good = got == set(range(-40, -32))
    ok &= good
    print('selftest: partial memset detected as UNINIT fp-40..fp-33:',
          'ok' if good else f'FAILED (got {sorted(got)})')

    checks = analyze(_prog(48, use_memcpy=True))      # memcpy from uninitialized
    got = set(range(-80, -32)) - checks[-1][3]
    good = got == set(range(-80, -32))
    ok &= good
    print('selftest: uninitialized memcpy src detected:',
          'ok' if good else 'FAILED')

    print('selftest:', 'PASS' if ok else 'FAIL')
    return 0 if ok else 1


def main():
    if '--selftest' in sys.argv:
        return selftest()
    obj = sys.argv[1] if len(sys.argv) > 1 else \
        'target/bpfel-unknown-none/release/libdirtywrap_guard_ebpf.so'
    endian, blob = read_text_section(obj, SEC)
    return report(analyze(decode(blob, endian)))


if __name__ == '__main__':
    sys.exit(main())
