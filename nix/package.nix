{
  lib,
  rustPlatform,
  cmake,
  pkg-config,
  perl,
  go,
  git,
  sqlite,
}:

let
  cargoToml = lib.importTOML ../Cargo.toml;
in
rustPlatform.buildRustPackage {
  pname = "yip";
  inherit (cargoToml.workspace.package) version;

  # Only what the build reads; reference checkouts and benchmarks stay out.
  src = lib.fileset.toSource {
    root = ../.;
    fileset = lib.fileset.unions [
      ../Cargo.toml
      ../Cargo.lock
      ../crates
      ../bin
      ../benches
      ../contrib
      ../example.config
    ];
  };

  cargoLock.lockFile = ../Cargo.lock;

  # BoringSSL (the TLS mimicry transport) builds with cmake, perl and go;
  # boring-sys applies its patches with git; its Rust bindings come from
  # bindgen.
  nativeBuildInputs = [
    cmake
    pkg-config
    perl
    go
    git
    rustPlatform.bindgenHook
  ];
  # cmake is for BoringSSL only; the package itself builds with cargo.
  dontUseCmakeConfigure = true;

  # buildRustPackage sets LIBSQLITE3_SYS_USE_PKG_CONFIG=1, so yip-ctrl's
  # rusqlite links nixpkgs' SQLite (found through pkg-config) instead of
  # building its bundled copy.
  buildInputs = [ sqlite ];

  cargoBuildFlags = [
    "-p"
    "yipd"
    "-p"
    "yip-ca"
    "-p"
    "yip-rendezvous-bin"
    "-p"
    "yip-ctrl"
  ];

  # The test suite needs network namespaces and root; CI runs it elsewhere.
  doCheck = false;

  postInstall = ''
    # yipd runs as the control client when called as yipctl.
    ln -s yipd $out/bin/yipctl
    install -Dm644 example.config $out/share/yip/example.config
    for unit in contrib/systemd/*.service; do
      sed "s#/usr/local/bin/#$out/bin/#g" "$unit" > "''${unit##*/}"
      install -Dm644 "''${unit##*/}" "$out/lib/systemd/system/''${unit##*/}"
    done
    # The yip and yip-operators groups and the yip-ctrl user (yip-ctrl.service
    # runs as it), and yip-ctrl's directories. On NixOS they apply when the
    # package is in systemd.packages, with systemd-sysusers enabled
    # (systemd.sysusers.enable); otherwise declare users.users.yip-ctrl.
    install -Dm644 -t $out/lib/sysusers.d contrib/sysusers/yip.conf contrib/sysusers/yip-ctrl.conf
    install -Dm644 -t $out/lib/tmpfiles.d contrib/tmpfiles/yip-ctrl.conf
  '';

  meta = {
    description = "Obfuscated, loss-tolerant mesh VPN";
    homepage = "https://github.com/femboyisp/yip";
    license = lib.licenses.agpl3Plus;
    mainProgram = "yipd";
    platforms = lib.platforms.linux;
  };
}
