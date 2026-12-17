# dirtywrap-guard - live eBPF LSM stopgap for CVE-2026-145930 ("Dirty Wrap")
#
# Internal-infrastructure spec. It is NOT distribution-policy clean:
# the build stage downloads pinned build inputs from the network
#   * rustup + pinned stable rust and a pinned nightly (aya 0.16 requires
#     rustc >= 1.98; the EL8/EL9 distro rust toolchains are far older, and
#     the BPF target needs nightly with -Z build-std)
#   * bpf-linker (static musl binary; no LLVM needed)
#   * crates.io dependencies (per Cargo.lock)
# For air-gapped mock/Koji buildroots, pre-seed them: "cargo vendor" plus
# the toolchain tarballs into SOURCES (see the commented lines below), and
# switch cargo invocations to --offline.
#
# Build on any target distro container, e.g.:
#   dnf install -y rpm-build systemd systemd-devel gcc tar zstd
#   rpmbuild -bb --define "_topdir $PWD/rpmbuild" rpm/dirtywrap-guard.spec

%global rust_stable   1.100.1
%global rust_nightly  nightly-2026-12-15
%global bpf_linker_v  0.13.0

# Where the throwaway toolchain lives during the build (kept out of the
# install root; shared by the build and check stages).
%global tcdir %{_builddir}/.toolchain

# Common environment for the pinned toolchain; first line of build/check.
%global tcenv export RUSTUP_HOME=%{tcdir}/rustup CARGO_HOME=%{tcdir}/cargo; export PATH=%{tcdir}/cargo/bin:$PATH; mkdir -p %{tcdir}

%ifarch aarch64
%global rustup_triple aarch64-unknown-linux-gnu
%global linker_asset  bpf-linker-aarch64-unknown-linux-musl
%else
%global rustup_triple x86_64-unknown-linux-gnu
%global linker_asset  bpf-linker-x86_64-unknown-linux-musl
%endif

Name:           dirtywrap-guard
Version:        0.3.0
Release:        2%{?dist}
Summary:        eBPF LSM mitigation for CVE-2026-145930 ("Dirty Wrap" kTLS local root)

License:        MIT OR Apache-2.0
URL:            https://www.openwall.com/lists/oss-security/2026-12-16/3
Source0:        %{name}-%{version}.tar.gz

BuildRequires:  gcc
BuildRequires:  systemd
BuildRequires:  systemd-devel
BuildRequires:  tar
BuildRequires:  zstd

Requires:       systemd
%{?systemd_requires}

ExclusiveArch:  x86_64 aarch64
# Rust strips its own binaries (profile.strip = true); no separate debuginfo.
%global debug_package %{nil}

%description
Loads an eBPF LSM program that refuses the setsockopt() calls required to
create a user-space kTLS socket (SOL_TLS options and TCP_ULP attach),
which is the only entry point to the kernel TLS record path exploited by
CVE-2026-145930 ("Dirty Wrap", unprivileged user -> root on kernels
v4.20..v7.4-rc6). Unlike blacklisting the `tls` module, this works while
the module is loaded and pinned by in-kernel consumers (bonding,
mlx5_core); in-kernel kTLS users (sunrpc, rxrpc) are unaffected.

This is a stopgap. Patch the kernel and remove this package.

%prep
%autosetup

%build
%tcenv

# --- pinned toolchains (see header for air-gap notes) ---
if [ ! -x "%{tcdir}/cargo/bin/rustup" ]; then
    curl -sSfL \
      "https://static.rust-lang.org/rustup/dist/%{rustup_triple}/rustup-init" \
      -o %{tcdir}/rustup-init
    chmod +x %{tcdir}/rustup-init
    %{tcdir}/rustup-init -y --no-modify-path --profile minimal \
      --default-toolchain %{rust_stable}
fi
rustup toolchain install %{rust_nightly} --profile minimal --component rust-src

if ! command -v bpf-linker >/dev/null; then
    curl -sSfL -o %{tcdir}/bpf-linker.tar.zst \
      "https://github.com/aya-rs/bpf-linker/releases/download/v%{bpf_linker_v}/%{linker_asset}.tar.zst"
    mkdir -p %{tcdir}/bl
    # EL8 tar predates the --zstd filter (tar 1.30); decompress explicitly.
    zstd -dc %{tcdir}/bpf-linker.tar.zst | tar -C %{tcdir}/bl -xf -
    install -m 0755 "$(find %{tcdir}/bl -name bpf-linker -type f | head -1)" \
      %{tcdir}/cargo/bin/bpf-linker
fi
rustc --version
cargo --version
bpf-linker --version

# --- guard version drift check ---
grep -q "^version = \"%{version}\"" agent/Cargo.toml \
  || { echo "ERROR: spec Version %{version} != agent/Cargo.toml"; exit 1; }

# kernel side: BPF target first (the agent embeds the object via build.rs)
cargo +'%{rust_nightly}' build -p dirtywrap-guard-ebpf --release \
  --target bpfel-unknown-none
# user side: embeds the object, single binary
cargo build --release -p dirtywrap-guard-agent

%check
%tcenv
cargo test --release -p dirtywrap-guard-agent

%install
install -D -m 0755 target/release/dirtywrap-guard-agent \
  %{buildroot}%{_bindir}/dirtywrap-guard-agent
# Install the unit with the RPM path instead of /usr/local/bin.
install -D -m 0644 deploy/dirtywrap-guard.service \
  %{buildroot}%{_unitdir}/dirtywrap-guard.service
sed -i 's|/usr/local/bin/|%{_bindir}/|' \
  %{buildroot}%{_unitdir}/dirtywrap-guard.service
install -D -m 0644 deploy/verify.sh %{buildroot}%{_datadir}/dirtywrap-guard/verify.sh

%post
%systemd_post dirtywrap-guard.service

%preun
%systemd_preun dirtywrap-guard.service

# Restart on upgrade: the running agent holds the old eBPF program, so a
# fixed package protects nothing until the service is restarted.
%postun
%systemd_postun_with_restart dirtywrap-guard.service

# Packages before 0.3.0 shipped no scriptlets, and on upgrade it is the OLD
# package's postun that runs, so the restart above never fires for them.
%triggerpostun -- %{name} < 0.3.0
systemctl try-restart dirtywrap-guard.service >/dev/null 2>&1 || :

%files
%license LICENSE-MIT LICENSE-APACHE
%doc README.md
%{_bindir}/dirtywrap-guard-agent
%{_unitdir}/dirtywrap-guard.service
%dir %{_datadir}/dirtywrap-guard
%attr(0755,root,root) %{_datadir}/dirtywrap-guard/verify.sh

%changelog
* Wed Dec 16 2026 Security Team <sec@example.invalid> - 0.1.0-2
- Fix BPF verifier rejection on RHEL 8 (and kernels >= 5.17): the audit
  Event's 7 trailing padding bytes were never written, so
  bpf_ringbuf_output() failed with "invalid indirect read from stack";
  padding is now an explicit zeroed field. Verified against the el8
  verifier error byte-for-byte.
- Add tools/stackcheck.py (verifier stack-init simulation) to CI.

* Wed Dec 16 2026 Security Team <sec@example.invalid> - 0.1.0-1
- Initial packaging: eBPF LSM stopgap for CVE-2026-145930 ("Dirty Wrap").
- Pinned rust/bpf-linker bootstrapped at build time (EL8/EL9 rust is too
  old for aya 0.16; BPF target needs nightly + bpf-linker).
- Works on el8/el9/el10: agent falls back to the legacy
  BPF_RAW_TRACEPOINT_OPEN attach on el8's backported BPF LSM, and does not
  read the 5.15+ `ret` ctx argument (uninitialized on el8).
