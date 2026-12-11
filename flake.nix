{
  description = "Push ACME (DNS-01 via httpreq) certificates to Shelly Gen2+ devices";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs =
    { self, nixpkgs }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "aarch64-darwin"
        "x86_64-darwin"
      ];
      forAll = f: nixpkgs.lib.genAttrs systems (s: f nixpkgs.legacyPackages.${s});
      mkPackage =
        pkgs:
        pkgs.buildGoModule {
          pname = "shelly-cert-push";
          version = "0.1.0";
          src = ./.;
          vendorHash = "sha256-0TmbgiFVmwoq7YQQVpDlrYKi2XPaSbV895kl+sWMRrY=";
          subPackages = [
            "cmd/shelly-cert-push"
            "internal/..."
          ];
          meta = {
            description = "Push ACME certificates to Shelly Gen2+ devices";
            license = pkgs.lib.licenses.mit;
            mainProgram = "shelly-cert-push";
          };
        };
    in
    {
      packages = forAll (pkgs: rec {
        shelly-cert-push = mkPackage pkgs;
        default = shelly-cert-push;
      });

      nixosModules.default = import ./nix/module.nix self;

      devShells = forAll (pkgs: {
        default = pkgs.mkShell {
          packages = [
            pkgs.go
            pkgs.gopls
            pkgs.pebble
          ];
          PEBBLE_BIN = "${pkgs.pebble}/bin/pebble";
          PEBBLE_CHALLTESTSRV_BIN = "${pkgs.pebble}/bin/pebble-challtestsrv";
        };
      });

      checks = forAll (pkgs: nixpkgs.lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
        # Starts the module's service and timer in a VM against a fake device.
        vm = import ./nix/tests/vm.nix { inherit self pkgs; };
      } // {
        # Unit tests with the fake Shelly device plus a real ACME DNS-01 flow
        # against pebble (the package build runs `go test` with these set).
        default = (mkPackage pkgs).overrideAttrs (old: {
          pname = "shelly-cert-push-tests";
          nativeCheckInputs = (old.nativeCheckInputs or [ ]) ++ [ pkgs.pebble ];
          doCheck = true;
          preCheck = ''
            export PEBBLE_BIN=${pkgs.pebble}/bin/pebble
            export PEBBLE_CHALLTESTSRV_BIN=${pkgs.pebble}/bin/pebble-challtestsrv
          '';
        });
        # Evaluating the module catches option/type errors early.
        module = pkgs.writeText "module-eval" (
          builtins.toJSON (
            (nixpkgs.lib.nixosSystem {
              system = pkgs.stdenv.hostPlatform.system;
              modules = [
                self.nixosModules.default
                {
                  boot.loader.grub.enable = false;
                  fileSystems."/" = {
                    device = "none";
                    fsType = "tmpfs";
                  };
                  system.stateVersion = "25.05";
                  services.shelly-cert-push = {
                    enable = true;
                    httpreqPasswordFile = "/run/secrets/example";
                    settings = {
                      acme = {
                        email = "ops@example.test";
                        endpoint = "https://dns.example.test/";
                        username = "acct";
                      };
                      device = [
                        {
                          name = "one";
                          address = "192.0.2.10";
                          hostnames = [ "one.example.test" ];
                        }
                      ];
                    };
                  };
                }
              ];
            }).config.systemd.services.shelly-cert-push.serviceConfig.ExecStart
          )
        );
      });
    };
}
