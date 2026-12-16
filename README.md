# dirtywrap-guard

Live mitigation for **CVE-2026-145930 "Dirty Wrap"** — a Linux kTLS bug that
lets **any unprivileged local user become root** by overwriting the page
cache of any file it can read.

- Advisory: <https://www.openwall.com/lists/oss-security/2026-12-16/3>
- Analysis & exploit: <https://agus.red/DirtyWrap>
- Fixed in: upstream `80a141905909` (v7.4-rc6), stables 6.1.195 / 6.6.165 /
  6.12.122 / 6.18.68 / 7.3.9, and distro errata.

**This is a stopgap, not the fix.** Patch the kernel, then remove it.

## Why not just blacklist the `tls` module?

The upstream mitigation (`install tls /bin/false` + `modprobe -r tls`) can't
be applied live: it does nothing for an already-loaded module, and unloading
fails whenever in-kernel consumers hold a reference (`bonding`, `mlx5_core`,
...). dirtywrap-guard blocks the *user-space socket API* instead, through an
eBPF LSM program on the `socket_setsockopt` hook:

```c
setsockopt(fd, SOL_TCP, TCP_ULP, "tls")        -> EPERM
setsockopt(fd, SOL_TLS, TLS_TX / TLS_RX, ...)  -> EPERM
```

No user-space kTLS socket can be created, so the vulnerable record path is
unreachable. SELinux does **not** stop the exploit; this does.

In-kernel kTLS users (`sunrpc`/NFS, `rxrpc`, hardware offload) call
`tls_set()` directly, never pass through this hook, and keep working.

## Requirements

- BPF LSM enabled: `bpf` listed in `/sys/kernel/security/lsm` (if missing,
  add `,bpf` to the `lsm=` kernel parameter and reboot).
- Kernel BTF (`/sys/kernel/btf/vmlinux`) — standard on current distros.
- Kernel ≥ 5.7. Run as root.

### Supported platforms

| Platform | Status |
|---|---|
| RHEL/Rocky/Alma 10.x | supported (developed & built against `6.12.0-211.el10_2`) |
| RHEL/Rocky/Alma 9.x | supported |
| RHEL/Rocky/Alma 8.x (`4.18.0-*`) | supported — BPF LSM, BTF, and `bpf` in the default LSM order are all backported; the agent auto-falls back to el8's legacy LSM attach API |
| Ubuntu / Debian / Fedora / SLES | should work — check `/sys/kernel/security/lsm` |
| Kernel < 5.7 or no BPF LSM | refuses to start, loudly |

## Building

```bash
# 1) eBPF program (needs nightly rust with rust-src, and bpf-linker on PATH)
rustup toolchain install nightly --component rust-src
cargo install bpf-linker
cargo +nightly build -p dirtywrap-guard-ebpf --release --target bpfel-unknown-none

# 2) agent; embeds the eBPF object from step 1
cargo build --release -p dirtywrap-guard-agent
```

To produce a binary that runs on old distros (no glibc version worries),
build the agent with `--target x86_64-unknown-linux-musl` — it links fully
static and is the same file on el8/el9/el10:

```bash
rustup target add x86_64-unknown-linux-musl
cargo build --release -p dirtywrap-guard-agent --target x86_64-unknown-linux-musl
```

## Deploying

```bash
sudo install -m 0755 target/release/dirtywrap-guard-agent /usr/local/bin/
sudo cp deploy/dirtywrap-guard.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now dirtywrap-guard
sudo ./deploy/verify.sh          # confirms the exploit's entry points are blocked
```

Audit log (every intercepted attempt):

```
$ journalctl -fu dirtywrap-guard
[dirtywrap-guard] BLOCKED pid=4242 uid=1000 comm="python3" setsockopt(SOL_TLS/TLS_TX) cgroup=...
```

`systemctl stop dirtywrap-guard` detaches cleanly — that is also the
rollback. The guard does not survive reboot; the kernel patch must.

### Policy modes

| Flag | Meaning |
|---|---|
| *(default)* | block all user-space kTLS setup |
| `--monitor` | log only, never block — recommended for the first day |
| `--allow-cgroup PATH` | exempt one service's cgroup v2 leaf, e.g. `/sys/fs/cgroup/system.slice/nginx.service` — preferred way to run a legitimate kTLS server |
| `--allow-root` | allow host root (init-ns uid 0); container roots stay blocked |
| `--allow-ulp-attach` | stop blocking `TCP_ULP` (only needed for other ULP users such as SMC; `SOL_TLS` stays blocked) |
| `--allow-user NAME` | exempt one host account, resolved to its uid on each node at startup (repeatable); combines with the modes above |

Set per-node options with a systemd drop-in, e.g.
`/etc/systemd/system/dirtywrap-guard.service.d/override.conf` (the empty
`ExecStart=` clears the packaged one; `After=nss-user-lookup.target` lets
sssd/LDAP accounts resolve at boot):

```ini
[Unit]
After=nss-user-lookup.target

[Service]
ExecStart=
ExecStart=/usr/bin/dirtywrap-guard-agent --allow-user svc-ktls --allow-user nfsproxy
```

`--allow-user` names go through NSS, so `/etc/passwd`, sssd and LDAP
accounts all resolve. A name that doesn't resolve on a node is logged and
stays blocked; the guard still attaches. Names are resolved once, so restart
the guard after creating or renumbering an exempt account. Only the host uid
is matched: a user namespace can't produce an exempt uid unless
`/etc/subuid` hands one out. The static musl build reads `/etc/passwd` only,
without sssd/LDAP. Use the RPM's glibc build where accounts come from a
directory.

## Limitations

- Mitigates the Dirty Wrap kTLS primitive only, not other local root bugs.
- kTLS sockets opened *before* the guard loaded are not revoked — restart
  legitimate kTLS services after deploying.
- An attacker who already has real host root can unload the guard.
  Unprivileged users, exploits pre-privilege-escalation, and containers
  (including namespaced root) cannot.
- `--allow-cgroup` matches the exact cgroup leaf; nested delegated cgroups
  must each be listed.
- Remove it once the kernel is patched.

## RPM & CI

`rpm/dirtywrap-guard.spec` builds on EL8/EL9/EL10 (it bootstraps its own
pinned Rust toolchain and `bpf-linker`, since distro rust is too old); the
spec header explains vendoring for air-gapped buildroots.

CI (`.github/workflows/build.yml`) builds and tests on ubuntu, then builds
RPMs per distro in `rockylinux:8/9/10` containers and asserts the shipped
binaries' glibc floors. Pushing a `v<version>` tag publishes the RPMs to a
GitHub Release.

## License

MIT OR Apache-2.0 (see `LICENSE-MIT`, `LICENSE-APACHE`).
