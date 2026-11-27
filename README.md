# nix-oo7-desktop

A NixOS desktop keyring built around [oo7](https://github.com/linux-credentials/oo7).
It includes a patched Secret Service daemon and portal backend, a PAM login
helper, and a NetworkManager secret agent.

## NixOS

Add this flake as an input and use the module in your NixOS configuration:

```nix
{
  imports = [inputs.nix-oo7-desktop.nixosModules.oo7Desktop];
  services.oo7Desktop.enable = true;
  networking.networkmanager.enable = true;
}
```

The module installs its overlay and enables the NixOS `services.oo7` module.
Don't run another Secret Service provider in the same graphical session.
The desktop should activate `graphical-session-pre.target` and
`graphical-session.target`.

By default, PAM hands the login password to oo7 after `pam_systemd`. When the
COSMIC greeter is enabled, the module also installs its PAM rules and binds
the daemon to `cosmic-session.target`. Set
`services.oo7Desktop.cosmicGreeterIntegration = false` to opt out of that
extra wiring.

TPM handoff is off by default. For authenticated `greetd` sessions,
`services.oo7Desktop.tpmHelperPackage` can point to a package with a compatible
`bin/provenance-oo7` broker. The flake does not provide the broker or enroll
users. Without a broker, password-based unlocking does not require a TPM.

Existing OpenVPN profiles can keep the NetworkManager connection-data key
`canix.oo7-nm-agent.otp`. Its `suffix` value still opts in to appending a
prompted one-time password to the stored password.

## Flake outputs

- `nixosModules.default` aliases `nixosModules.oo7Desktop`.
- `overlays.default` adds the patched packages without enabling services.
- On `x86_64-linux` and `aarch64-linux`, `packages` exports `oo7`,
  `oo7-server`, `oo7-portal`, `oo7-pam`, and `oo7-nm-agent` (also `default`).
- `formatter` and `checks` cover formatting, agent tests, PAM packaging, and
  NixOS module evaluation with and without the COSMIC greeter.

```sh
nix flake check --max-jobs 2 --cores 4
```
