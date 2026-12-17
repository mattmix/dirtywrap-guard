#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# verify.sh - check that the dirtywrap-guard mitigation is effective.
#
# Run this as an UNPRIVILEGED user (the threat model of CVE-2026-145930).
# It only makes two harmless setsockopt() calls that a legitimate program
# (or the Dirty Wrap exploit) must make in order to obtain a kTLS socket;
# it does not splice, send TLS records, or touch any file contents.
#
# Exit code 0 = guard effective (or kTLS already impossible), 1 = NOT protected.

set -u
rc=0

echo "== host =="
uname -r
[ -e /sys/kernel/security/lsm ] && echo "LSM order: $(cat /sys/kernel/security/lsm)"

if ! lsmod 2>/dev/null | awk '$1=="tls"{print "tls module: loaded, refcount "$3" ("$4")"}'; then :; fi
lsmod 2>/dev/null | awk '$1=="tls"' | grep -q . || echo "tls module: not loaded (host already safe from kTLS until something loads it)"

echo
echo "== guard =="
if systemctl is-active --quiet dirtywrap-guard 2>/dev/null; then
    echo "service: active"
else
    echo "service: NOT active (setsockopt probes below are decisive anyway)"
fi
if command -v bpftool >/dev/null 2>&1; then
    if bpftool prog list 2>/dev/null | grep -q "block_ktls"; then
        echo "eBPF program 'block_ktls': loaded"
    else
        echo "eBPF program 'block_ktls': not found (needs root to list; may be hidden from you)"
    fi
fi

echo
echo "== probes (as user $(id -un), uid $(id -u)) =="
python3 - <<'PY' || rc=1
import ctypes, errno, socket, sys

libc = ctypes.CDLL(None, use_errno=True)
try:
    libc.setsockopt.argtypes = [ctypes.c_int] * 3 + [ctypes.c_void_p, ctypes.c_uint]
except Exception:
    pass

SOL_TCP, TCP_ULP = 6, 31
SOL_TLS, TLS_TX = 282, 1
failed = []

def probe(name, fd, level, opt, val):
    libc.setsockopt.restype = ctypes.c_int
    # use raw libc so we see the true errno (socket.setsockopt also works,
    # but the raw call is exact about which libc call is refused)
    r = libc.setsockopt(fd, level, opt, val, len(val))
    err = errno.errorcode[ctypes.get_errno()] if r != 0 else "OK"
    blocked = r != 0 and err in ("EPERM", "EACCES")
    print(f"  {name}: {'BLOCKED (' + err + ')' if blocked else err}")
    return blocked

s1 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
b1 = probe("setsockopt(SOL_TCP, TCP_ULP, \"tls\")", s1.fileno(), SOL_TCP, TCP_ULP, b"tls\x00")
s1.close()

# A 34-byte buffer stands in for tls12_crypto_info_aes_gcm_128; the LSM hook
# fires before any parsing, so the content does not matter for the verdict.
s2 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
b2 = probe("setsockopt(SOL_TLS, TLS_TX, ...)", s2.fileno(), SOL_TLS, TLS_TX, b"\x00" * 34)
s2.close()

# The SOL_TLS probe decides: the guard refuses it in every blocking mode.
# TCP_ULP is informational, since --allow-ulp-attach lets it through by
# design, so a blocked TCP_ULP alone must not count as protected.
if b2:
    if not b1:
        print("  note: TCP_ULP attach was not refused (--allow-ulp-attach?);")
        print("  SOL_TLS key install is still blocked.")
    sys.exit(0)
if b1:
    print("  WARNING: TCP_ULP attach was refused but SOL_TLS was NOT.")
    print("  The guard is not blocking kTLS key install; it may be an old")
    print("  build - upgrade and restart the dirtywrap-guard service.")
else:
    print("  WARNING: neither kTLS entry point was refused.")
print("  If a guard is loaded, check its mode (--monitor / --allow-cgroup /")
print("  --allow-root / --allow-user) - or the module may not be")
print("  loadable on this host at all.")
sys.exit(1)
PY

echo
if [ "$rc" -eq 0 ]; then
    echo "RESULT: kTLS cannot be set up by this user -> CVE-2026-145930 unreachable via this path."
else
    echo "RESULT: NOT PROTECTED - user-space kTLS can still be configured."
fi
exit "$rc"
