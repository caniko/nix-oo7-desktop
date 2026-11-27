{
  description = "Patched oo7 desktop keyring, PAM module, and NetworkManager secret agent";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    flake-parts = {
      url = "github:hercules-ci/flake-parts/ea2630b7470978622c7689a1ff75d2b389175399";
      inputs.nixpkgs-lib.follows = "nixpkgs";
    };
    treefmt-nix = {
      url = "github:numtide/treefmt-nix/a0a97e31a897a3537eea5c49df4f8adaa83b3b37";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    # Only the formatter modules are needed, not Harbor's build inputs.
    harbor = {
      url = "git+https://github.com/caniko/harbor.git?ref=feat/harbor-monorepo-components&rev=e39fec7d8882fb2b87943ebcc3376767cdcb5f8a&submodules=1";
      flake = false;
    };
    crane.url = "github:ipetkov/crane/eb35abda9f232cc6610b1d1e3200d15c49b7ac54";
    oo7-src = {
      url = "github:linux-credentials/oo7/04c44e14d8e71110aec45ef5e3e3b12658e1002b";
      flake = false;
    };
  };

  outputs = inputs @ {self, ...}:
    inputs.flake-parts.lib.mkFlake {inherit inputs;} {
      systems = ["x86_64-linux" "aarch64-linux"];

      flake = {
        overlays.default = import ./pkgs/oo7 {inherit (inputs) crane oo7-src;};
        nixosModules = rec {
          oo7Desktop = import ./modules/nixos/oo7-desktop.nix self.overlays.default;
          default = oo7Desktop;
        };
      };

      perSystem = {
        pkgs,
        system,
        ...
      }: let
        patched = pkgs.extend self.overlays.default;
        treefmt = inputs.treefmt-nix.lib.evalModule pkgs (import ./nix/treefmt.nix {
          inherit (inputs) harbor;
        });
      in {
        packages = {
          inherit (patched) oo7-nm-agent oo7-pam oo7-server oo7-portal oo7;
          default = patched.oo7-nm-agent;
        };
        formatter = treefmt.config.build.wrapper;
        checks =
          {
            formatting = treefmt.config.build.check self;
            inherit (patched) oo7-nm-agent;
          }
          // import ./nix/module-checks.nix {
            inherit (inputs) nixpkgs;
            inherit (self.nixosModules) oo7Desktop;
            inherit pkgs system;
          };
      };
    };
}
