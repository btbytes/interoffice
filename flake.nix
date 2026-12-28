{
  description = "interoffice — local single-binary message board for people, agents, and headless Tailscale hosts";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";
  };

  outputs =
    { self, nixpkgs }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "aarch64-darwin"
        "x86_64-darwin"
      ];
      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
    in
    {
      overlays.default = final: _prev: {
        interoffice = final.callPackage ./nix/package.nix { };
      };

      packages = forAllSystems (pkgs: rec {
        interoffice = pkgs.callPackage ./nix/package.nix { };
        default = interoffice;
      });

      apps = forAllSystems (pkgs: {
        default = {
          type = "app";
          program = "${self.packages.${pkgs.system}.interoffice}/bin/interoffice";
        };
      });

      devShells = forAllSystems (pkgs: {
        default = pkgs.mkShell {
          packages = with pkgs; [
            go
            sqlite
          ];
        };
      });

      # Home Manager module: installs `interoffice`, sets INTEROFFICE_DATA_DIR (default ~/appdata/interoffice),
      # and optionally runs a user background service on Linux (systemd) or macOS (launchd).
      homeManagerModules.default =
        {
          config,
          lib,
          pkgs,
          ...
        }:
        let
          cfg = config.services.interoffice;
          defaultPkg = self.packages.${pkgs.system}.interoffice;
        in
        {
          options.services.interoffice = {
            enable = lib.mkEnableOption "interoffice local message board";

            package = lib.mkOption {
              type = lib.types.package;
              default = defaultPkg;
              description = "The interoffice package to install and run.";
            };

            dataDir = lib.mkOption {
              type = lib.types.str;
              default = "${config.home.homeDirectory}/appdata/interoffice";
              description = "Local application directory for board.db, blobs, operator.token, and config.json.";
            };

            host = lib.mkOption {
              type = lib.types.str;
              default = "tailscale";
              description = "Bind address ('tailscale', '127.0.0.1', '0.0.0.0', or an explicit IP).";
            };

            port = lib.mkOption {
              type = lib.types.port;
              default = 8765;
              description = "TCP port to listen on.";
            };

            replicaDir = lib.mkOption {
              type = lib.types.nullOr lib.types.str;
              default = null;
              description = "Optional local directory for periodic SQLite snapshot backups.";
            };

            enableDaemon = lib.mkOption {
              type = lib.types.bool;
              default = false;
              description = "Run `interoffice serve` automatically as a user daemon.";
            };
          };

          config = lib.mkIf cfg.enable {
            home.packages = [ cfg.package ];

            home.sessionVariables = {
              INTEROFFICE_DATA_DIR = cfg.dataDir;
            };

            systemd.user.services.interoffice = lib.mkIf (cfg.enableDaemon && pkgs.stdenv.isLinux) {
              Unit = {
                Description = "interoffice local message board";
                After = [ "network-online.target" ];
              };
              Service = {
                Environment = [ "INTEROFFICE_DATA_DIR=${cfg.dataDir}" ];
                ExecStartPre = "${cfg.package}/bin/interoffice init --data-dir ${lib.escapeShellArg cfg.dataDir}";
                ExecStart = lib.concatStringsSep " " (
                  [
                    "${cfg.package}/bin/interoffice"
                    "serve"
                    "--data-dir"
                    (lib.escapeShellArg cfg.dataDir)
                    "--host"
                    (lib.escapeShellArg cfg.host)
                    "--port"
                    (toString cfg.port)
                  ]
                  ++ lib.optionals (cfg.replicaDir != null) [
                    "--replica"
                    (lib.escapeShellArg cfg.replicaDir)
                  ]
                );
                Restart = "on-failure";
                RestartSec = 3;
              };
              Install.WantedBy = [ "default.target" ];
            };

            launchd.agents.interoffice = lib.mkIf (cfg.enableDaemon && pkgs.stdenv.isDarwin) {
              enable = true;
              config = {
                ProgramArguments =
                  [
                    "/bin/sh"
                    "-c"
                    "${cfg.package}/bin/interoffice init --data-dir ${lib.escapeShellArg cfg.dataDir} && exec ${cfg.package}/bin/interoffice serve --data-dir ${lib.escapeShellArg cfg.dataDir} --host ${lib.escapeShellArg cfg.host} --port ${toString cfg.port}${
                      lib.optionalString (cfg.replicaDir != null) " --replica ${lib.escapeShellArg cfg.replicaDir}"
                    }"
                  ];
                EnvironmentVariables = {
                  INTEROFFICE_DATA_DIR = cfg.dataDir;
                };
                RunAtLoad = true;
                KeepAlive = true;
              };
            };
          };
        };

      # NixOS system service module for headless servers on your Tailscale network.
      nixosModules.default =
        {
          config,
          lib,
          pkgs,
          ...
        }:
        let
          cfg = config.services.interoffice;
          defaultPkg = self.packages.${pkgs.system}.interoffice;
        in
        {
          options.services.interoffice = {
            enable = lib.mkEnableOption "interoffice local message board service";

            package = lib.mkOption {
              type = lib.types.package;
              default = defaultPkg;
              description = "The interoffice package to use.";
            };

            user = lib.mkOption {
              type = lib.types.str;
              default = "interoffice";
              description = "System user under which interoffice runs.";
            };

            group = lib.mkOption {
              type = lib.types.str;
              default = "interoffice";
              description = "System group under which interoffice runs.";
            };

            dataDir = lib.mkOption {
              type = lib.types.str;
              default = "/var/lib/interoffice";
              description = "Local directory for board.db, blobs, and operator.token (override to e.g. /home/<user>/appdata/interoffice).";
            };

            host = lib.mkOption {
              type = lib.types.str;
              default = "tailscale";
              description = "Bind address ('tailscale', '127.0.0.1', '0.0.0.0', or an explicit IP).";
            };

            port = lib.mkOption {
              type = lib.types.port;
              default = 8765;
              description = "TCP port to listen on.";
            };

            replicaDir = lib.mkOption {
              type = lib.types.nullOr lib.types.str;
              default = null;
              description = "Optional local directory for periodic consistent SQLite snapshots.";
            };
          };

          config = lib.mkIf cfg.enable {
            environment.systemPackages = [ cfg.package ];

            users.users.${cfg.user} = lib.mkIf (cfg.user == "interoffice") {
              isSystemUser = true;
              group = cfg.group;
              home = cfg.dataDir;
              createHome = true;
            };
            users.groups.${cfg.group} = lib.mkIf (cfg.group == "interoffice") { };

            systemd.services.interoffice = {
              description = "interoffice local message board";
              wantedBy = [ "multi-user.target" ];
              after = [
                "network-online.target"
                "tailscaled.service"
              ];
              wants = [ "network-online.target" ];
              serviceConfig = {
                User = cfg.user;
                Group = cfg.group;
                Environment = [ "INTEROFFICE_DATA_DIR=${cfg.dataDir}" ];
                ExecStartPre = "${cfg.package}/bin/interoffice init --data-dir ${lib.escapeShellArg cfg.dataDir}";
                ExecStart = lib.concatStringsSep " " (
                  [
                    "${cfg.package}/bin/interoffice"
                    "serve"
                    "--data-dir"
                    (lib.escapeShellArg cfg.dataDir)
                    "--host"
                    (lib.escapeShellArg cfg.host)
                    "--port"
                    (toString cfg.port)
                  ]
                  ++ lib.optionals (cfg.replicaDir != null) [
                    "--replica"
                    (lib.escapeShellArg cfg.replicaDir)
                  ]
                );
                Restart = "on-failure";
                RestartSec = 3;
                UMask = "0077";
              };
            };
          };
        };
    };
}
