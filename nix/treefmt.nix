{harbor}: {
  imports = [
    "${harbor}/components/core/nix/treefmt/nix.nix"
    "${harbor}/components/core/nix/treefmt/toml.nix"
    "${harbor}/components/rust/nix/treefmt/rust.nix"
  ];
  projectRootFile = "flake.nix";
  programs.rustfmt.edition = "2021";
  # This file is copied into upstream's edition-2024 PAM crate at build time.
  programs.rustfmt.excludes = ["pkgs/oo7-pam/tpm-session.rs"];
}
