# dirtywrap-guard

Live stopgap mitigation for **CVE-2026-145930 "Dirty Wrap"** — a Linux kTLS
(net/tls) bug that lets **any unprivileged local user become root** by
overwriting the page cache of any file it can read (the public exploit
rewrites `/bin/su` in memory).

* Advisory: <https://www.openwall.com/lists/oss-security/2026-12-16/3>
* Write-up / exploit: <https://agus.red/DirtyWrap>
* Fix: upstream `80a141905909` (v7.4-rc6) and stables 6.1.195, 6.6.165,
  6.12.122, 6.18.68, 7.3.9 — **patch your kernels; this guard is a bridge,
  not the destination.**

## Why this exists when the advisory says "just blacklist the module"

The upstream mitigation (`install tls /bin/false` + `modprobe -r tls`) fails
in two very common cases:

1. **The `tls` module is already loaded and referenced** by in-kernel
   consumers (e.g. `bonding`, `mlx5_core` — exactly the situation on the
   RHEL 10.2 host this was developed on). `modprobe -r tls` is impossible
   while the refcount is non-zero, and an `install`/blacklist line changes
   nothing for an already-loaded module.
2. **You cannot reboot yet** to apply a modprobe change.

dirtywrap-guard instead blocks the *user-space socket API* for kTLS at the
`socket_setsockopt` **eBPF LSM hook**, which fires for every `setsockopt(2)`:

```c
setsockopt(fd, SOL_TCP, TCP_ULP, "tls")          // attach TLS ULP  -> EPERM
setsockopt(fd, SOL_TLS, TLS_TX / TLS_RX, ...)    // install crypto  -> EPERM
```

Both calls are refused ⇒ no user-space kTLS socket can exist ⇒ the
vulnerable splice()/send() record-ring code (`tls_sw_sendmsg` /
`sk_msg_clone`) is unreachable. No kTLS socket, no Dirty Wrap.

This does **not** touch in-kernel kTLS users (`sunrpc`, `rxrpc`): they call
`tls_set()` directly and never pass through `security_socket_setsockopt()`,
so NFS with kTLS and hardware offload keep working.

The exploit works even with SELinux enforcing, so SELinux policy is not an
alternative; blocking the socket API is.

## Repository layout

```
dirtywrap-guard/
├── ebpf/          # kernel side: Aya eBPF LSM program (Rust, no_std)
├── agent/         # user side: loader + policy + audit logger (Rust, aya)
└── deploy/
    ├── dirtywrap-guard.service   # systemd unit
    └── verify.sh                 # post-deployment effectiveness check
```

## Requirements

* Kernel with **BPF LSM enabled**: `bpf` appears in
  `/sys/kernel/security/lsm`. If it does not, add `,bpf` to the `lsm=`
  kernel parameter and reboot (then this no longer qualifies as
  "no-reboot").
* Kernel BTF (`/sys/kernel/btf/vmlinux`) — standard on all current distros.
* Ring buffers (`BPF_MAP_TYPE_RINGBUF`) for the audit stream.

### Verified matrix

| Platform | Status |
|---|---|
| RHEL/Rocky/Alma 10.x (`6.12.0-211.el10_2`), BTF present | **built and type-checked here**; `bpf` is in the default LSM order |
| RHEL/Rocky/Alma 9.x | supported (same LSM/BTF story as el10); agent tested against same APIs |
| RHEL/Rocky/Alma 8.x (`4.18.0-*`) | **supported** — RHEL 8 backported BPF LSM (`CONFIG_BPF_LSM=y`), kernel BTF (`CONFIG_DEBUG_INFO_BTF=y`) and `CONFIG_LSM="...,selinux,bpf"` ships **bpf enabled by default**, plus ring buffers (`kernel/bpf/ringbuf.c`). Two el8 quirks are handled by this code: the backport predates `bpf_link_create` for LSM (the agent falls back to the legacy `BPF_RAW_TRACEPOINT_OPEN` attach, which is where el8 attaches LSM progs), and it predates the trailing `ret` context argument (we deliberately don't read it, so the program verifies on el8 too). Note el8 also requires `CAP_SYS_ADMIN` for `bpf()` (CAP_BPF landed in 5.8), so keep the agent root-privileged (the provided unit already is). |
| Ubuntu / Debian / Fedora / SLES | should work; confirm `bpf` in `/sys/kernel/security/lsm` first |
| Kernel < 5.7, or BPF LSM not enabled | cannot attach; the agent fails loudly rather than half-working |

## Building

```bash
# 1) kernel side (needs a nightly rust with rust-src + bpf-linker on PATH)
rustup toolchain install nightly --component rust-src
cargo install bpf-linker            # or grab a musl release tarball
cargo +nightly build -p dirtywrap-guard-ebpf --release --target bpfel-unknown-none

# 2) user side; build.rs embeds the eBPF object from step 1
cargo build --release -p dirtywrap-guard-agent
# -> target/release/dirtywrap-guard-agent  (single static-ish binary)
```

If step 1 is skipped, the binary still builds but refuses to run and tells
you to do step 1. Commit `Cargo.lock` (binary project — reproducibility),
and note the eBPF crate is excluded from host-target workspace builds
(`default-members`), which is why `cargo check` at the root only checks the
agent; the `+nightly --target bpfel-unknown-none` build *is* the eBPF gate.

## RPM packaging & CI

- **`rpm/dirtywrap-guard.spec`** — builds on EL8/EL9/EL10. Because aya 0.16
  requires rustc >= 1.98 (EL8/9 distro rust is much older) and the BPF
  target needs nightly + `bpf-linker`, `%build` bootstraps *pinned* toolchains
  itself (rustup + stable/nightly + prebuilt musl `bpf-linker`). That is
  deliberate for internal infra; for air-gapped mock/Koji, pre-seed SOURCES
  (see the spec header) and use `--offline`.
  - installs `/usr/bin/dirtywrap-guard-agent`, the systemd unit (ExecStart
    rewritten to `%_unitdir`-appropriate path), and `verify.sh` under
    `%_datadir/dirtywrap-guard/`.
  - `%check` runs the unit tests + the `aya_obj` parse test.

  Local build:
  ```bash
  dnf install -y rpm-build systemd systemd-devel gcc tar zstd
  # create the source tarball with the same allow-list the workflow uses,
  # then:
  rpmbuild -bb --define "_topdir $PWD/rpmbuild" rpm/dirtywrap-guard.spec
  ```
- **`.github/workflows/build.yml`** — `test` job (eBPF build + unit tests +
  object parse) gates `rpm` matrix builds in `rockylinux:8/9/10` containers;
  RPMs uploaded as artifacts named `dirtywrap-guard-<el8|el9|el10>`.

Deploy after `rpm -ivh`: `systemctl enable --now dirtywrap-guard`.

## License

MIT OR Apache-2.0 (see `LICENSE-MIT`, `LICENSE-APACHE`).

## Deploying

```bash
sudo install -m 0755 target/release/dirtywrap-guard-agent /usr/local/bin/
sudo cp deploy/dirtywrap-guard.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now dirtywrap-guard
sudo systemctl status dirtywrap-guard          # must be "active"
sudo ./deploy/verify.sh                        # as root or unprivileged
```

Audit trail: `journalctl -fu dirtywrap-guard` prints every attempt:

```
[dirtywrap-guard] BLOCKED pid=4242 uid=1000 comm="python3" setsockopt(SOL_TLS/TLS_TX) cgroup=...
```

Stopping the guard (`systemctl stop dirtywrap-guard`) detaches the program
cleanly — use it to roll back; it survives no reboots (that's the patch's
job).

### Policy modes

| Flag | Meaning |
|---|---|
| *(default)* | deny **all** user-space kTLS setup (equivalent of upstream module mitigation) |
| `--allow-root` | also allow real host root (init-userns uid 0) to set up kTLS. Container roots have non-zero global uids and stay blocked |
| `--allow-cgroup PATH` | exempt a specific service's cgroup v2 leaf, e.g. `/sys/fs/cgroup/system.slice/nginx.service` — prefer this over `--allow-root` for legitimate kTLS servers |
| `--allow-ulp-attach` | don't block `setsockopt(SOL_TCP, TCP_ULP,...)` (needed only for SMC/explicit md5sig ULP users; still blocks SOL_TLS) |
| `--monitor` | audit-only: log what would be blocked (roll out this way first if you fear breaking a kTLS user) |

## Scope & limitations (read honestly)

* Protects against the **Dirty Wrap kTLS primitive** only (page-cache write
  via splice into a kTLS record). It does not mitigate other LPEs.
* **Pre-existing kTLS sockets** established before the guard was loaded
  are not revoked; restart processes that legitimately use kTLS (nginx,
  envoy, ...) after loading the guard so they re-handshake via cgroups
  you exempted, and prefer deploying at service start (systemd `Wants=`).
* An attacker who already has **host root** (true init-ns uid 0) can
  unload the guard. Unprivileged users, containers (even namespaced-root
  ones), and pre-root exploit code cannot.
* The guard is user-space kTLS only; an in-kernel kTLS user (sunrpc)
  theoretically reaching the same buggy record path is unaffected by
  design — those callers are privileged or kernel-internal, not the CVE's
  threat model.
* `bpf_get_current_cgroup_id()` matching is exact-leaf: nested delegated
  cgroups must each be listed.
* Keep it only until the kernel is patched; then remove it. Every LSM hook
  you add is permanent operational cost.

## Threat-model note

The public exploit needs exactly: socket(), setsockopt(ULP/SOL_TLS),
splice(), send(). We refuse at step 2, before any splicing or ring state
exists, which is strictly before the vulnerable code path and cheaper than
catching the malformed record later.
