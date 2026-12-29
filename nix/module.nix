# NixOS module: services.yip (yipd) and services.yip.rendezvous.
# The units mirror contrib/systemd/*.service: same capabilities and sandboxing.
self:
{
  config,
  lib,
  pkgs,
  utils,
  ...
}:

let
  cfg = config.services.yip;
  inherit (lib)
    mkEnableOption
    mkIf
    mkOption
    types
    ;
in
{
  options.services.yip = {
    enable = mkEnableOption "the yip mesh VPN daemon (yipd)";

    package = mkOption {
      type = types.package;
      default = self.packages.${pkgs.stdenv.hostPlatform.system}.yip;
      defaultText = lib.literalExpression "yip.packages.\${system}.yip";
      description = "The yip package to use.";
    };

    configFile = mkOption {
      type = types.str;
      example = "/etc/yip/yipd.conf";
      description = ''
        Path to the yipd config. It holds the node's private key, so keep it out
        of the Nix store: point at a file managed outside Nix (or by a secrets
        tool). The package ships an example at share/yip/example.config.
      '';
    };

    controlSocket = mkOption {
      type = types.nullOr types.str;
      default = "/run/yipd/yip.sock";
      description = ''
        yipd's control socket, passed as `--control-default`: the config's
        `control_socket=` wins, and if the socket cannot be opened yipd logs
        it and runs without one. Root and yipd's own user control yipd;
        members of the `yip` group read its status (`yipctl status`, `peers`).
        `null` opens no control socket; `systemctl reload yipd` works either way.
      '';
    };

    certFile = mkOption {
      type = types.nullOr types.str;
      default = null;
      example = "/var/lib/yip/node.cert";
      description = ''
        File holding this node's certificate, passed to yipd as `--cert`, which
        overrides the config's `cert=`. A node that renews its certificate
        online saves each renewal over this file, so it must be writable:
        `/var/lib/yip` (the unit's `StateDirectory`) is, while a file from
        `environment.etc` is a link into the read-only Nix store, where every
        save fails and a restart loads the old certificate. Put the first
        certificate there once (`yip-ca enroll --out /var/lib/yip/node.cert`).
        The file must exist when yipd starts. With a coordination service
        (`control_url=` in the config), `--cert` wins over a certificate saved
        by enrolment, so put the certificate there first. With `null` (the default) the
        config's `cert=` is used unchanged.
      '';
    };

    rendezvous = {
      enable = mkEnableOption "the yip rendezvous and relay server (yip-rendezvous)";
      extraArgs = mkOption {
        type = types.listOf types.str;
        default = [
          "--listen-udp"
          "0.0.0.0:443"
        ];
        description = ''
          Arguments for yip-rendezvous. They must say how nodes register:
          `--roots <path> --network-id <hex32>` (signed registrations,
          recommended), `--roots-dir <dir>`, `--allow-unsigned` (anyone can
          claim any node id, GHSA-6h6h), or `--listen-tcp` (registrations over
          the TLS front only). The server will not start without one.
        '';
        example = [
          "--listen-udp"
          "0.0.0.0:443"
          "--roots"
          "/etc/yip/roots.pem"
          "--network-id"
          "00000000000000000000000000000000"
        ];
      };
    };
  };

  config = lib.mkMerge [
    (mkIf cfg.enable {
      boot.kernelModules = [ "tun" ];

      # yipctl (and yipd, yip-ca) on PATH for the control socket.
      environment.systemPackages = [ cfg.package ];

      # Members of `yip` may use yipd's control socket without root.
      users.groups.yip = { };
      users.groups.yip-operators = { };

      systemd.services.yipd = {
        description = "yip high-performance obfuscated mesh VPN daemon";
        documentation = [ "https://github.com/femboyisp/yip" ];
        after = [
          "network.target"
          "network-online.target"
        ];
        wants = [ "network-online.target" ];
        wantedBy = [ "multi-user.target" ];
        # Addresses and routes; nft for an exit route under rp_filter=1.
        path = [
          pkgs.iproute2
          pkgs.nftables
        ];
        serviceConfig = {
          Type = "simple";
          ExecStart = utils.escapeSystemdExecArgs (
            [
              (lib.getExe' cfg.package "yipd")
              cfg.configFile
            ]
            ++ lib.optionals (cfg.certFile != null) [
              "--cert"
              cfg.certFile
            ]
            ++ lib.optionals (cfg.controlSocket != null) [
              "--control-default"
              cfg.controlSocket
            ]
          );
          # `systemctl reload yipd`: SIGHUP re-reads the config.
          ExecReload = "${pkgs.coreutils}/bin/kill -HUP $MAINPID";
          Restart = "always";
          RestartSec = "3s";
          # yipd gives itself 45 s to put routes and DNS back after SIGTERM.
          TimeoutStopSec = 50;

          CapabilityBoundingSet = [
            "CAP_NET_ADMIN"
            "CAP_NET_RAW"
            "CAP_BPF"
            "CAP_IPC_LOCK"
            # Ports below 1024: listen=0.0.0.0:443, the DNS stub's port 53.
            "CAP_NET_BIND_SERVICE"
            # Gives the control socket to the yip group.
            "CAP_CHOWN"
          ];
          AmbientCapabilities = [
            "CAP_NET_ADMIN"
            "CAP_NET_RAW"
            "CAP_BPF"
            "CAP_IPC_LOCK"
            "CAP_NET_BIND_SERVICE"
          ];
          LimitMEMLOCK = "infinity";
          DeviceAllow = [ "/dev/net/tun rw" ];

          ProtectSystem = "strict";
          ProtectHome = true;
          NoNewPrivileges = true;
          PrivateTmp = true;
          ProtectControlGroups = true;
          ProtectKernelModules = true;
          ProtectKernelLogs = true;
          RestrictRealtime = true;
          LockPersonality = true;
          MemoryDenyWriteExecute = true;
          RestrictNamespaces = false;

          RuntimeDirectory = "yipd";
          RuntimeDirectoryMode = "0755";
          # The lock on exit routes is in there: a second yipd must not lose
          # it when this one stops.
          RuntimeDirectoryPreserve = "yes";
          ConfigurationDirectory = "yip";
          # ProtectSystem = "strict" leaves /etc/yip read-only; yipd saves a
          # renewed certificate over its cert= file there.
          ReadWritePaths = [ "/etc/yip" ];
          # /var/lib/yip, writable: the place for a renewing node's certFile
          # when /etc/yip comes from environment.etc (read-only store links).
          StateDirectory = "yip";
          StateDirectoryMode = "0700";
        };
      };
    })

    (mkIf cfg.rendezvous.enable {
      assertions = [
        {
          assertion = lib.any (flag: lib.elem flag cfg.rendezvous.extraArgs) [
            "--roots"
            "--roots-dir"
            "--allow-unsigned"
            "--listen-tcp"
          ];
          message = ''
            services.yip.rendezvous.extraArgs must say how nodes register: add
            "--roots" <path> "--network-id" <hex32> (signed registrations,
            recommended) or "--allow-unsigned" (anyone can claim any node id).
          '';
        }
      ];
      systemd.services.yip-rendezvous = {
        description = "yip rendezvous & relay server";
        documentation = [ "https://github.com/femboyisp/yip" ];
        after = [
          "network.target"
          "network-online.target"
        ];
        wants = [ "network-online.target" ];
        wantedBy = [ "multi-user.target" ];
        serviceConfig = {
          Type = "simple";
          ExecStart = lib.escapeShellArgs (
            [ (lib.getExe' cfg.package "yip-rendezvous") ] ++ cfg.rendezvous.extraArgs
          );
          Restart = "always";
          RestartSec = "3s";
          # Exit status 2: the arguments are wrong, and will be again.
          RestartPreventExitStatus = 2;

          CapabilityBoundingSet = [ "CAP_NET_BIND_SERVICE" ];
          AmbientCapabilities = [ "CAP_NET_BIND_SERVICE" ];

          ProtectSystem = "strict";
          ProtectHome = true;
          NoNewPrivileges = true;
          PrivateTmp = true;

          RuntimeDirectory = "yip-rendezvous";
        };
      };
    })
  ];
}
