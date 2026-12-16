// SPDX-License-Identifier: MIT OR Apache-2.0
//
// dirtywrap-guard — eBPF LSM program (kernel side)
//
// Stopgap mitigation for CVE-2026-145930 ("Dirty Wrap"), a kTLS (net/tls)
// bug that lets any unprivileged user overwrite the page cache of any file
// they can read: splice() page-cache pages into a kTLS socket record, then
// wrap a send() copy back onto them via the sk_msg ring cursor bug.
// Unprivileged user -> root.
//
// The exploit needs a *user-space kTLS socket*, which can only be created
// through the socket option API:
//
//   setsockopt(fd, SOL_TCP, TCP_ULP, "tls")        // attach the TLS ULP
//   setsockopt(fd, SOL_TLS, TLS_TX / TLS_RX, ...)  // install crypto info
//
// We hook `socket_setsockopt`, which fires for every setsockopt(2) syscall,
// and refuse both calls above. No user-space kTLS socket can be
// established, so the vulnerable send()/splice() record path is never
// reached. This is the live, no-reboot equivalent of the upstream
// mitigation (preventing the `tls` module from loading), and unlike the
// modprobe mitigation it also works when the module is already loaded and
// pinned by other consumers (bonding, mlx5_core), which cannot unload it.
//
// Only the *user-space socket API* is blocked: in-kernel kTLS consumers
// (sunrpc, rxrpc, ...) call tls_set() directly without going through the
// security_socket_setsockopt() hook, and kernel-module references to `tls`
// are untouched.
#![no_std]
#![no_main]

use aya_ebpf::{
    cty::c_int,
    helpers::{
        bpf_get_current_cgroup_id, bpf_get_current_comm, bpf_get_current_pid_tgid,
        bpf_get_current_uid_gid,
    },
    macros::{lsm, map},
    maps::{Array, HashMap, RingBuf},
    programs::LsmContext,
};

// --- UAPI constants (include/uapi/linux/tcp.h, include/uapi/linux/tls.h) ---
const SOL_TCP: c_int = 6;
const TCP_ULP: c_int = 31;
const SOL_TLS: c_int = 282;
const EPERM: c_int = 1;

// --- CONFIG map layout (Array<u32>) ---
/// Policy mode, see MODE_* below. Default 0 (most restrictive).
const CFG_MODE: u32 = 0;
/// Bit flags, see FLAG_* below.
const CFG_FLAGS: u32 = 1;

const MODE_DENY_ALL: u32 = 0; // block all user-space kTLS setup (equivalent to upstream mitigation)
const MODE_ALLOW_HOST_ROOT: u32 = 1; // additionally allow real host root (init-ns uid 0)
const MODE_MONITOR: u32 = 2; // observe and audit only, never block

const FLAG_ALLOW_TCP_ULP: u32 = 1 << 0; // relax the TCP_ULP block

// --- STATS map layout (Array<u64>) ---
const STAT_HITS: u32 = 0; // kTLS-related setsockopt() calls seen
const STAT_BLOCKED: u32 = 1; // calls denied with EPERM
const STAT_ALLOWED_ROOT: u32 = 2;
const STAT_ALLOWED_CGROUP: u32 = 3;
const STAT_MONITOR_HITS: u32 = 4;
const STAT_ALLOWED_USER: u32 = 5;

// --- event decisions (reported to user space over the ring buffer) ---
const DEC_MONITOR: u8 = 0;
const DEC_BLOCKED: u8 = 1;
const DEC_ALLOW_ROOT: u8 = 2;
const DEC_ALLOW_CGROUP: u8 = 3;
const DEC_ALLOW_USER: u8 = 4;

const TASK_COMM_LEN: usize = 16;

/// One audit record per intercepted setsockopt(). Keep in sync with the
/// decoder in `agent/src/main.rs`.
///
/// NOTE: `comm` (align 1) ends at byte 41, so `#[repr(C)]` rounds the struct
/// to 48 bytes with a 7-byte tail gap. The BPF verifier rejects handing any
/// never-written stack byte to a helper ("invalid indirect read from stack"),
/// and LLVM does *not* materialize stores for implicit padding (a struct
/// literal or `Default::default()` leaves it uninitialized). So the padding
/// is an explicit field that `emit()` writes — that is the only codegen the
/// verifier accepts, on RHEL 8 and mainline alike.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct Event {
    pub cgroup_id: u64,
    pub tgid: u32,
    pub uid: u32,
    pub level: u32, // setsockopt() `level` argument
    pub optname: u32, // setsockopt() `optname` argument
    pub decision: u8, // DEC_*
    pub comm: [u8; TASK_COMM_LEN],
    pub pad: [u8; 7], // explicit tail padding; keeps every byte written
}

/// Policy configuration, written by the agent before the program is attached.
#[map]
static CONFIG: Array<u32> = Array::with_max_entries(2, 0);

/// Cgroup ids exempted from the block (cgroup v2 directory inode number).
#[map]
static CGROUP_ALLOW: HashMap<u64, u8> = HashMap::with_max_entries(64, 0);

/// Host (init user namespace) uids exempted from the block. The agent fills
/// it from `--allow-user NAME`, resolving each name on the node at startup.
#[map]
static UID_ALLOW: HashMap<u32, u8> = HashMap::with_max_entries(64, 0);

/// Counters, see STAT_* above.
#[map]
static STATS: Array<u64> = Array::with_max_entries(6, 0);

/// Audit stream consumed by the user-space agent.
#[map]
static EVENTS: RingBuf = RingBuf::with_byte_size(64 * 1024, 0);

#[inline(always)]
fn cfg(idx: u32, default: u32) -> u32 {
    CONFIG.get(idx).copied().unwrap_or(default)
}

#[inline(always)]
fn bump(idx: u32) {
    unsafe {
        if let Some(c) = STATS.get_ptr_mut(idx) {
            *c += 1;
        }
    }
}

#[inline(always)]
fn cgroup_id() -> u64 {
    unsafe { bpf_get_current_cgroup_id() }
}

#[inline(always)]
fn emit(decision: u8, level: c_int, optname: c_int) {
    let mut event = Event::default();
    event.cgroup_id = cgroup_id();
    event.tgid = (bpf_get_current_pid_tgid() >> 32) as u32;
    event.uid = (bpf_get_current_uid_gid() & 0xffff_ffff) as u32;
    event.level = level as u32;
    event.optname = optname as u32;
    event.decision = decision;
    event.comm = bpf_get_current_comm().unwrap_or([0; TASK_COMM_LEN]);
    // MUST stay: the verifier requires every byte of the 48-byte window
    // handed to bpf_ringbuf_output() to have been written. `pad` exists
    // precisely because Default/literals never store implicit padding.
    event.pad = [0u8; 7];
    let _ = EVENTS.output(&event, 0);
}

#[lsm(hook = "socket_setsockopt")]
pub fn block_ktls(ctx: LsmContext) -> c_int {
    match unsafe { try_block_ktls(ctx) } {
        Ok(ret) => ret,
        Err(ret) => ret,
    }
}

unsafe fn try_block_ktls(ctx: LsmContext) -> Result<c_int, c_int> {
    // socket_setsockopt(struct socket *sock, int level, int optname).
    //
    // Note: kernels >= 5.15 additionally expose the previous LSM return
    // value as a trailing ctx argument. We deliberately do NOT read it:
    // RHEL 8 backports BPF LSM without that feature, where the slot is
    // uninitialized, and on every kernel the core LSM chain only calls us
    // after all preceding (non-BPF) modules already allowed the call.
    let level: c_int = ctx.arg(1);
    let optname: c_int = ctx.arg(2);

    // Is this a call that can create or configure a user-space kTLS socket?
    let is_tls_level = level == SOL_TLS;
    let flags = cfg(CFG_FLAGS, 0);
    let is_ulp_attach = level == SOL_TCP && optname == TCP_ULP && (flags & FLAG_ALLOW_TCP_ULP) == 0;

    if !is_tls_level && !is_ulp_attach {
        return Ok(0); // not our business
    }

    bump(STAT_HITS);

    // Exempt cgroups configured by the operator (legitimate kTLS servers).
    let cgrp = cgroup_id();
    if CGROUP_ALLOW.get_ptr(&cgrp).is_some() {
        bump(STAT_ALLOWED_CGROUP);
        emit(DEC_ALLOW_CGROUP, level, optname);
        return Ok(0);
    }

    let mode = cfg(CFG_MODE, MODE_DENY_ALL);
    if mode == MODE_MONITOR {
        bump(STAT_MONITOR_HITS);
        emit(DEC_MONITOR, level, optname);
        return Ok(0);
    }

    // bpf_get_current_uid_gid() returns the *global* (init user namespace)
    // uid, so uids inside a user namespace do NOT match by their in-namespace
    // value: userns containers (mapped to high host uids) stay blocked.
    let uid = (bpf_get_current_uid_gid() & 0xffff_ffff) as u32;

    if mode == MODE_ALLOW_HOST_ROOT && uid == 0 {
        bump(STAT_ALLOWED_ROOT);
        emit(DEC_ALLOW_ROOT, level, optname);
        return Ok(0);
    }

    if UID_ALLOW.get_ptr(&uid).is_some() {
        bump(STAT_ALLOWED_USER);
        emit(DEC_ALLOW_USER, level, optname);
        return Ok(0);
    }

    // Deny: setsockopt() fails with EPERM, no kTLS socket exists, and the
    // Dirty Wrap record-ring bug is unreachable for this process.
    bump(STAT_BLOCKED);
    emit(DEC_BLOCKED, level, optname);
    Err(-EPERM)
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
