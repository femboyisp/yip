{
  description = "yip: obfuscated, loss-tolerant mesh VPN";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs =
    { self, nixpkgs }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
      ];
      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
    in
    {
      packages = forAllSystems (pkgs: rec {
        yip = pkgs.callPackage ./nix/package.nix { };
        default = yip;
      });

      nixosModules = rec {
        yip = import ./nix/module.nix self;
        default = yip;
      };

      checks = forAllSystems (pkgs: {
        # services.yip.certFile reaches yipd as `--cert`, and is absent by
        # default.
        module-cert-file =
          let
            unitWith =
              extra:
              (nixpkgs.lib.nixosSystem {
                inherit (pkgs.stdenv.hostPlatform) system;
                modules = [
                  self.nixosModules.default
                  extra
                  {
                    services.yip.enable = true;
                    services.yip.configFile = "/etc/yip/yipd.conf";
                    boot.loader.grub.enable = false;
                    fileSystems."/" = {
                      device = "none";
                      fsType = "tmpfs";
                    };
                    system.stateVersion = "25.11";
                  }
                ];
              }).config.systemd.units."yipd.service".unit;
            withCert = unitWith { services.yip.certFile = "/var/lib/yip/node.cert"; };
            noCert = unitWith { };
            noSocket = unitWith { services.yip.controlSocket = null; };
          in
          pkgs.runCommand "yip-module-cert-file" { } ''
            grep -E '^ExecStart=.*yipd" "/etc/yip/yipd.conf" "--cert" "/var/lib/yip/node.cert" "--control-default" "/run/yipd/yip.sock"$' ${withCert}/yipd.service
            grep -E '^ExecStart=.*yipd" "/etc/yip/yipd.conf" "--control-default" "/run/yipd/yip.sock"$' ${noCert}/yipd.service
            grep -E '^ExecStart=.*yipd" "/etc/yip/yipd.conf"$' ${noSocket}/yipd.service
            if grep -q -e '--cert' ${noCert}/yipd.service; then
              echo "unexpected --cert in the default unit"
              exit 1
            fi
            grep -E '^StateDirectory=yip$' ${noCert}/yipd.service
            grep -E '^ExecReload=.*/bin/kill -HUP [$]MAINPID$' ${noCert}/yipd.service
            touch $out
          '';
        package = self.packages.${pkgs.stdenv.hostPlatform.system}.yip;
        # yipctl is a link to yipd, and the module puts it on PATH.
        yipctl =
          let
            yip = self.packages.${pkgs.stdenv.hostPlatform.system}.yip;
            system = nixpkgs.lib.nixosSystem {
              inherit (pkgs.stdenv.hostPlatform) system;
              modules = [
                self.nixosModules.default
                {
                  services.yip.enable = true;
                  services.yip.configFile = "/etc/yip/yipd.conf";
                  boot.loader.grub.enable = false;
                  fileSystems."/" = {
                    device = "none";
                    fsType = "tmpfs";
                  };
                  system.stateVersion = "25.11";
                }
              ];
            };
          in
          assert builtins.elem yip system.config.environment.systemPackages;
          pkgs.runCommand "yip-yipctl" { } ''
            test "$(readlink ${yip}/bin/yipctl)" = yipd
            ${yip}/bin/yipctl --version | grep -q '^yipd '
            touch $out
          '';
        # The module evaluates and renders a yipd unit with the hardening and
        # capabilities of contrib/systemd/yipd.service.
        module =
          let
            system = nixpkgs.lib.nixosSystem {
              inherit (pkgs.stdenv.hostPlatform) system;
              modules = [
                self.nixosModules.default
                {
                  services.yip.enable = true;
                  services.yip.configFile = "/etc/yip/yipd.conf";
                  boot.loader.grub.enable = false;
                  fileSystems."/" = {
                    device = "none";
                    fsType = "tmpfs";
                  };
                  system.stateVersion = "25.11";
                }
              ];
            };
          in
          system.config.systemd.units."yipd.service".unit;
      });

      formatter = forAllSystems (pkgs: pkgs.nixfmt-rfc-style);
    };
}
