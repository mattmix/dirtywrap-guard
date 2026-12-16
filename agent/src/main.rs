// SPDX-License-Identifier: MIT OR Apache-2.0
//
// dirtywrap-guard agent (user space)
//
// Loads the dirtywrap-guard eBPF LSM program, applies policy from the
// command line, keeps the guard attached for as long as it runs (systemd
// supervises it; stopping the agent detaches the guard), and pretty-prints
// an audit event for every kTLS socket-option attempt that is blocked or
// observed.

use std::{
    mem::{offset_of, size_of},
    os::unix::fs::MetadataExt,
    process::ExitCode,
    thread::sleep,
    time::{Duration, Instant},
};

use anyhow::{bail, Context, Result};
use aya::{
    include_bytes_aligned,
    maps::{Array, HashMap, RingBuf},
    programs::Lsm,
    Btf, Ebpf,
};

const OBJ: &[u8] = include_bytes_aligned!(concat!(env!("OUT_DIR"), "/dirtywrap-guard-ebpf"));

// Must match ebpf/src/lib.rs
const CFG_MODE: u32 = 0;
const CFG_FLAGS: u32 = 1;
const FLAG_ALLOW_TCP_ULP: u32 = 1 << 0;
const MODE_DENY_ALL: u32 = 0;
const MODE_ALLOW_HOST_ROOT: u32 = 1;
const MODE_MONITOR: u32 = 2;

const DEC_MONITOR: u8 = 0;
const DEC_BLOCKED: u8 = 1;
const DEC_ALLOW_ROOT: u8 = 2;
const DEC_ALLOW_CGROUP: u8 = 3;
const DEC_ALLOW_USER: u8 = 4;

const STATS_LEN: usize = 6;
const STAT_NAMES: [&str; STATS_LEN] = [
    "kTLS setsockopt seen",
    "blocked",
    "allowed (host root)",
    "allowed (exempt cgroup)",
    "monitor-mode passes",
    "allowed (exempt user)",
];

#[cfg(test)]
mod layout_tests {
    use super::*;

    /// Sanity-check the decoder against the kernel-side layout: we mirror
    /// the `#[repr(C)]` `Event` from `ebpf/src/lib.rs` here, these
    /// assertions pin the offsets the decoder relies on.
    #[test]
    fn event_layout_matches_kernel_side() {
        assert_eq!(size_of::<Event>(), 48);
        assert_eq!(offset_of!(Event, cgroup_id), 0);
        assert_eq!(offset_of!(Event, tgid), 8);
        assert_eq!(offset_of!(Event, uid), 12);
        assert_eq!(offset_of!(Event, level), 16);
        assert_eq!(offset_of!(Event, optname), 20);
        assert_eq!(offset_of!(Event, decision), 24);
        assert_eq!(offset_of!(Event, comm), 25);
    }
}

#[derive(Default)]
struct Config {
    mode: u32,
    flags: u32,
    allow_cgroups: Vec<u64>,
    allow_users: Vec<String>,
}

fn usage() {
    print!(
        "dirtywrap-guard - CVE-2026-145930 (\"Dirty Wrap\") kTLS mitigation

Loads an eBPF LSM program that refuses the setsockopt() calls needed to
create a user-space kTLS socket, which is the only entry point to the
vulnerable kernel TLS record path (SOL_TLS options and TCP_ULP attach).

USAGE:
  dirtywrap-guard [OPTIONS]            (must run as root)

OPTIONS:
  --monitor                  log attempts, do not block (rollout testing)
  --allow-root               also allow real host root (init-ns uid 0) to
                             set up kTLS; containers and unprivileged users
                             stay blocked
  --allow-cgroup PATH        exempt a cgroup v2 directory, e.g.
                             /sys/fs/cgroup/system.slice/nginx.service
                             (repeatable; the *exact* leaf cgroup of the
                             service must be listed)
  --allow-ulp-attach         do not block setsockopt(SOL_TCP, TCP_ULP, ...)
                             (weakens the guard; only needed for SMC or
                             explicit md5sig ULP users)
  --allow-user NAME          exempt a host user account, resolved to its
                             uid on this node at startup (repeatable).
                             Names that do not resolve are logged and stay
                             blocked; restart the guard after adding or
                             renumbering an account
  -h, --help                 show this help

Default policy is equivalent to the upstream mitigation (module blacklist):
all user-space kTLS setup is refused. Run under systemd to keep the guard
attached; stopping the service detaches it.
"
    );
}

fn parse_args() -> Result<Config> {
    let mut cfg = Config::default();
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--monitor" => cfg.mode = MODE_MONITOR,
            "--allow-root" => cfg.mode = MODE_ALLOW_HOST_ROOT,
            "--allow-ulp-attach" => cfg.flags |= FLAG_ALLOW_TCP_ULP,
            "--allow-user" => {
                let name = args.next().context("--allow-user needs a NAME")?;
                cfg.allow_users.push(name);
            }
            "--allow-cgroup" => {
                let path = args.next().context("--allow-cgroup needs a PATH")?;
                let id = std::fs::metadata(&path)
                    .with_context(|| format!("cannot stat cgroup path {path}"))?
                    .ino();
                cfg.allow_cgroups.push(id);
            }
            "-h" | "--help" => {
                usage();
                std::process::exit(0);
            }
            other => bail!("unknown option {other:?} (see --help)"),
        }
    }
    Ok(cfg)
}

/// Resolve a user name to its host uid through NSS (`/etc/passwd`, sssd,
/// LDAP, ...), as configured on this node. `Ok(None)` means no such user.
fn lookup_uid(name: &str) -> Result<Option<u32>> {
    let cname = std::ffi::CString::new(name)
        .with_context(|| format!("user name {name:?} contains a NUL byte"))?;
    let mut buf = vec![0 as libc::c_char; 4096];
    loop {
        // SAFETY: zeroed passwd is a valid out-parameter; buf outlives the
        // call and we only read pw_uid, which does not point into buf.
        let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
        let mut result: *mut libc::passwd = std::ptr::null_mut();
        let rc = unsafe {
            libc::getpwnam_r(cname.as_ptr(), &mut pwd, buf.as_mut_ptr(), buf.len(), &mut result)
        };
        match rc {
            0 if result.is_null() => return Ok(None),
            0 => return Ok(Some(pwd.pw_uid)),
            libc::ERANGE if buf.len() < 1 << 20 => buf.resize(buf.len() * 2, 0),
            e => {
                return Err(std::io::Error::from_raw_os_error(e))
                    .with_context(|| format!("looking up user {name:?}"));
            }
        }
    }
}

fn opt_name(level: u32, optname: u32) -> String {
    const TLS_TX: u32 = 1;
    const TLS_RX: u32 = 2;
    const SOL_TCP: u32 = 6;
    const TCP_ULP: u32 = 31;
    const SOL_TLS: u32 = 279;
    match (level, optname) {
        (SOL_TLS, TLS_TX) => "SOL_TLS/TLS_TX".into(),
        (SOL_TLS, TLS_RX) => "SOL_TLS/TLS_RX".into(),
        (SOL_TLS, o) => format!("SOL_TLS/opt_{o}"),
        (SOL_TCP, TCP_ULP) => "SOL_TCP/TCP_ULP".into(),
        (l, o) => format!("level_{l}/opt_{o}"),
    }
}

fn comm_of(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

/// Event layout mirrors the `#[repr(C)]` `Event` in ebpf/src/lib.rs
/// (asserted against by the `layout_tests` module below); offset_of! keeps
/// the decoder honest without a shared crate.
#[repr(C)]
#[derive(Default)]
#[allow(dead_code)]
struct Event {
    cgroup_id: u64,
    tgid: u32,
    uid: u32,
    level: u32,
    optname: u32,
    decision: u8,
    comm: [u8; 16],
}

fn decode(raw: &[u8]) -> Option<(u64, u32, u32, u32, u32, u8, String)> {
    if raw.len() < size_of::<Event>() {
        return None;
    }
    let g = |o: usize| u64::from_ne_bytes(raw[o..o + 8].try_into().unwrap());
    let w = |o: usize| u32::from_ne_bytes(raw[o..o + 4].try_into().unwrap());
    Some((
        g(offset_of!(Event, cgroup_id)),
        w(offset_of!(Event, tgid)),
        w(offset_of!(Event, uid)),
        w(offset_of!(Event, level)),
        w(offset_of!(Event, optname)),
        raw[offset_of!(Event, decision)],
        comm_of(&raw[offset_of!(Event, comm)..offset_of!(Event, comm) + 16]),
    ))
}

/// Attach the LSM program.
///
/// Modern kernels (>= 5.15) attach LSM programs via bpf_link_create, which
/// is what `Lsm::attach()` uses. RHEL 8 / Rocky 8 backported BPF LSM from
/// the ~5.7-5.11 era, where the only attach path is
/// `bpf(BPF_RAW_TRACEPOINT_OPEN)` (link_create does not know BPF_LSM_MAC
/// there). Fall back to that raw syscall when the modern attach is refused.
/// The returned raw-tracepoint fd *is* the link: we keep it open for the
/// life of the process, so stopping the agent detaches the guard.
fn attach_with_fallback(program: &mut Lsm) -> Result<()> {
    use std::os::fd::{AsFd, AsRawFd, IntoRawFd};
    match program.attach() {
        Ok(_link_id) => {
            // The link is tracked by the program object; it stays attached
            // until the program is dropped/unloaded.
            return Ok(());
        }
        Err(e) if matches!(
            raw_os_error(&e),
            Some(libc::EINVAL) | Some(libc::EOPNOTSUPP)
        ) => {
            eprintln!("modern LSM attach unsupported ({e}); trying legacy raw-tracepoint attach");
            let prog_fd = program.fd().context("program has no fd")?.as_fd().as_raw_fd();
            let link_fd = raw_tracepoint_attach(prog_fd)
                .context("legacy attach also failed (kernel without BPF LSM?)")?;
            // Leak the link fd into the process lifetime; closing all fds
            // at exit detaches cleanly.
            let _ = link_fd.into_raw_fd();
            Ok(())
        }
        Err(e) => Err(e).context("attaching to socket_setsockopt hook"),
    }
}

/// Walk an error chain looking for the underlying syscall errno.
fn raw_os_error<E: std::error::Error + 'static>(e: &E) -> Option<i32> {
    let mut src: Option<&(dyn std::error::Error + 'static)> = Some(e);
    while let Some(s) = src {
        if let Some(io) = s.downcast_ref::<std::io::Error>() {
            return io.raw_os_error();
        }
        src = s.source();
    }
    None
}

#[repr(C)]
#[derive(Default)]
struct RawTracepointOpen {
    name: u64,
    prog_fd: u32,
    _pad: u32,
}

/// bpf(BPF_RAW_TRACEPOINT_OPEN) with name = NULL: the attach point is the
/// bpf_lsm_* function already baked into the program's attach_btf_id. This
/// is how libbpf of the 5.7..5.14 era attached LSM programs (e.g. RHEL 8's
/// backport). The returned fd holds the attachment.
fn raw_tracepoint_attach(prog_fd: i32) -> std::io::Result<std::fs::File> {
    use std::os::fd::FromRawFd;
    const BPF_RAW_TRACEPOINT_OPEN: libc::c_long = 9;
    let attr = RawTracepointOpen {
        name: 0, // LSM attach via btf_id: name must be NULL
        prog_fd: prog_fd as u32,
        _pad: 0,
    };
    let mut last = None;
    // Usizeof of the uapi struct varied; probe the sizes the kernel accepts.
    for size in [16u32, 12, 8] {
        // SAFETY: attr is a valid POD buffer of at least `size` bytes for
        // each probed size; bpf() only reads `size` bytes from it.
        let r = unsafe {
            libc::syscall(
                libc::SYS_bpf,
                BPF_RAW_TRACEPOINT_OPEN,
                &attr as *const RawTracepointOpen,
                size,
            )
        };
        if r >= 0 {
            return Ok(unsafe { std::fs::File::from_raw_fd(r as i32) });
        }
        last = Some(std::io::Error::last_os_error());
    }
    Err(last.unwrap_or_else(|| std::io::Error::from_raw_os_error(libc::EINVAL)))
}

fn run(cfg: &Config) -> Result<()> {
    let mut bpf = Ebpf::load(OBJ).context("loading eBPF object (running as root?)")?;

    // --- apply policy before attaching, so there is no unprotected window ---
    let mut config_map: Array<_, u32> = Array::try_from(
        bpf.take_map("CONFIG")
            .context("CONFIG map missing from object")?,
    )
    .map_err(|e| anyhow::anyhow!("CONFIG map: {e}"))?;
    let mode_name = match cfg.mode {
        MODE_DENY_ALL => "deny-all (upstream-equivalent)",
        MODE_ALLOW_HOST_ROOT => "block-until-privilege (host root exempt)",
        MODE_MONITOR => "monitor-only",
        _ => unreachable!(),
    };
    config_map
        .set(CFG_MODE, &cfg.mode, 0)
        .context("writing CONFIG/mode")?;
    config_map
        .set(CFG_FLAGS, &cfg.flags, 0)
        .context("writing CONFIG/flags")?;

    if !cfg.allow_cgroups.is_empty() {
        let mut cgroups: HashMap<_, u64, u8> = HashMap::try_from(
            // Borrow, don't take: a taken map is closed when dropped, and
            // the program (loaded below) needs its fd to still be open.
            bpf.map_mut("CGROUP_ALLOW")
                .context("CGROUP_ALLOW map missing from object")?,
        )
        .map_err(|e| anyhow::anyhow!("CGROUP_ALLOW map: {e}"))?;
        for id in &cfg.allow_cgroups {
            cgroups.insert(id, &1u8, 0).context("writing CGROUP_ALLOW")?;
        }
    }

    // Resolve exempt users on this node. A name that does not resolve (typo,
    // account not provisioned here, directory service down at boot) is
    // logged and skipped: that user stays blocked and the guard still
    // attaches, rather than leaving the whole host unguarded.
    if !cfg.allow_users.is_empty() {
        let mut uids: HashMap<_, u32, u8> = HashMap::try_from(
            // Borrow, don't take: a taken map is closed when dropped, and
            // the program (loaded below) needs its fd to still be open.
            bpf.map_mut("UID_ALLOW")
                .context("UID_ALLOW map missing from object")?,
        )
        .map_err(|e| anyhow::anyhow!("UID_ALLOW map: {e}"))?;
        for name in &cfg.allow_users {
            match lookup_uid(name) {
                Ok(Some(uid)) => {
                    uids.insert(&uid, &1u8, 0).context("writing UID_ALLOW")?;
                    println!("exempt user: {name} (uid {uid})");
                }
                Ok(None) => eprintln!("warning: --allow-user {name:?}: no such user on this node; it stays blocked"),
                Err(e) => eprintln!("warning: --allow-user {name:?}: {e:#}; it stays blocked"),
            }
        }
    }

    // --- attach ---
    let btf = Btf::from_sys_fs().context("reading kernel BTF (/sys/kernel/btf)")?;
    let program: &mut Lsm = bpf
        .program_mut("block_ktls")
        .context("eBPF program 'block_ktls' missing from object")?
        .try_into()?;
    program
        .load("socket_setsockopt", &btf)
        .context("loading LSM program (is BPF LSM enabled? check /sys/kernel/security/lsm for 'bpf')")?;
    attach_with_fallback(program)?;

    println!("dirtywrap-guard attached to socket_setsockopt; policy: {mode_name}");
    let scope = if cfg.flags & FLAG_ALLOW_TCP_ULP != 0 {
        "SOL_TLS (TCP_ULP attach allowed!)".to_string()
    } else {
        "SOL_TLS and TCP_ULP".to_string()
    };
    println!("user-space kTLS setup via setsockopt({scope}) is guarded (CVE-2026-145930)");

    // --- audit loop: pretty-print events + periodic stats, until killed ---
    let mut events: RingBuf<_> = RingBuf::try_from(
        bpf.take_map("EVENTS")
            .context("EVENTS map missing from object")?,
    )
    .map_err(|e| anyhow::anyhow!("EVENTS map: {e}"))?;
    let stats: Array<_, u64> = Array::try_from(        bpf.take_map("STATS")
            .context("STATS map missing from object")?,
    )
    .map_err(|e| anyhow::anyhow!("STATS map: {e}"))?;
    let mut last_stats = [0u64; STATS_LEN];
    let mut next_stats_print = Instant::now() + Duration::from_secs(60);

    loop {
        while let Some(item) = events.next() {
            let Some((cgroup_id, tgid, uid, level, optname, decision, comm)) = decode(&item)
            else {
                continue;
            };
            let verdict = match decision {
                DEC_MONITOR => "MONITOR-PASS",
                DEC_BLOCKED => "BLOCKED",
                DEC_ALLOW_ROOT => "ALLOWED-root",
                DEC_ALLOW_CGROUP => "ALLOWED-cgroup",
                DEC_ALLOW_USER => "ALLOWED-user",
                _ => "ALLOWED-?",
            };
            println!(
                "[dirtywrap-guard] {verdict} pid={tgid} uid={uid} comm={comm:?} \
                 setsockopt({}) cgroup={cgroup_id}",
                opt_name(level, optname),
            );
        }

        if Instant::now() >= next_stats_print {
            next_stats_print = Instant::now() + Duration::from_secs(60);
            let mut cur = [0u64; STATS_LEN];
            for (i, slot) in cur.iter_mut().enumerate() {
                *slot = stats.get(&(i as u32), 0).unwrap_or(0);
            }
            if cur != last_stats {
                last_stats = cur;
                let joined = STAT_NAMES
                    .iter()
                    .zip(&cur)
                    .map(|(n, v)| format!("{n}={v}"))
                    .collect::<Vec<_>>()
                    .join("  ");
                println!("[dirtywrap-guard] stats: {joined}");
            }
        }

        sleep(Duration::from_millis(100));
    }
}

fn main() -> ExitCode {
    let cfg = match parse_args() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("dirtywrap-guard: {e:#}");
            return ExitCode::FAILURE;
        }
    };
    if OBJ.is_empty() {
        eprintln!(
            "dirtywrap-guard: the eBPF program was not embedded at build time.\n\
             Build it first (see README):\n\
             \x20 cargo +nightly build -p dirtywrap-guard-ebpf --release --target bpfel-unknown-none"
        );
        return ExitCode::FAILURE;
    }
    match run(&cfg) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("dirtywrap-guard: {e:#}");
            if let Some(sr) = e.root_cause().downcast_ref::<std::io::Error>()
                && sr.raw_os_error() == Some(libc::EPERM)
            {
                eprintln!("hint: loading BPF requires root (CAP_BPF + CAP_MAC_ADMIN).");
            }
            ExitCode::FAILURE
        }
    }
}
