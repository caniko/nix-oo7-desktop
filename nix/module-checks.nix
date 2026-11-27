{
  nixpkgs,
  oo7Desktop,
  pkgs,
  system,
}: let
  inherit (pkgs) lib;
  evaluate = modules:
    nixpkgs.lib.nixosSystem {
      inherit system;
      modules =
        [
          oo7Desktop
          {
            system.stateVersion = "26.11";
            services.oo7Desktop.enable = true;
            networking.networkmanager.enable = true;
          }
        ]
        ++ modules;
    };
  standard = evaluate [];
  cosmic = evaluate [{services.displayManager.cosmic-greeter.enable = true;}];
  check = name: {
    config,
    pkgs,
    ...
  }: isCosmic: let
    pam = config.security.pam.services;
    services = config.systemd.user.services;
    agent = services.oo7-nm-agent;
    daemon = services.oo7-daemon;
    validLogin = {rules, ...}:
      rules.auth.unix.control
      == "required"
      && !rules.auth.deny.enable
      && rules.auth.oo7.enable
      && rules.auth.unix.order < rules.auth.oo7.order
      && validPassword rules.password
      && rules.session.oo7.enable
      && rules.session.systemd.order < rules.session.oo7.order
      && rules.session.oo7.order < rules.session.limits.order
      && rules.session.oo7.settings.auto_start
      && rules.session.oo7.modulePath == "${pkgs.oo7-pam}/lib/security/pam_oo7.so";
    validPassword = password:
      password.unix.control
      == "required"
      && password.oo7.enable
      && password.unix.order < password.oo7.order;
  in
    assert lib.assertMsg (config.services.oo7.enable && config.services.oo7Desktop.tpmHelperPackage == null) "Expected oo7 with the non-TPM default";
    assert lib.assertMsg (validLogin pam.login && validPassword pam.passwd.rules.password) "Invalid login or passwd PAM ordering";
    assert lib.assertMsg (
      if isCosmic
      then config.services.greetd.enable && validLogin pam.cosmic-greeter
      else !(pam ? cosmic-greeter)
    ) "Unexpected COSMIC greeter PAM wiring";
    assert lib.assertMsg (
      daemon.wantedBy
      == ["graphical-session-pre.target"]
      && !daemon.restartIfChanged
      && daemon.partOf
      == [
        (
          if isCosmic
          then "cosmic-session.target"
          else "graphical-session.target"
        )
      ]
    ) "Unexpected oo7 daemon lifecycle";
    assert lib.assertMsg (
      lib.elem "oo7-daemon.service" agent.after
      && lib.elem "oo7-daemon.service" agent.wants
      && agent.partOf == ["graphical-session.target"]
      && agent.wantedBy == ["graphical-session.target"]
      && agent.serviceConfig.ExecStart == lib.getExe pkgs.oo7-nm-agent
      && agent.environment.OO7_NM_OPENVPN_AUTH_DIALOG == "${pkgs.networkmanager-openvpn}/libexec/nm-openvpn-auth-dialog"
    ) "Unexpected NetworkManager agent wiring";
      pkgs.writeText name "ok\n";
in {
  nixos-module = check "oo7-desktop-nixos-module" standard false;
  nixos-module-cosmic = check "oo7-desktop-nixos-module-cosmic" cosmic true;

  # Validate the installed paths without booting a VM or starting a PAM session.
  pam-package = pkgs.runCommand "oo7-desktop-pam-package" {nativeBuildInputs = [pkgs.binutils];} ''
    pam=${standard.pkgs.oo7-pam}/lib/security/pam_oo7.so
    helper=${standard.pkgs.oo7-server}/libexec/oo7-daemon-login
    test -x "$helper"
    test ! -e ${standard.pkgs.oo7-server}/share/dbus-1/services/org.freedesktop.secrets.service
    readelf -d "$pam" > elf
    grep -F 'Shared library: [libpam.so.0]' elf
    strings "$pam" > symbols
    grep -Fx "$helper" symbols
    touch "$out"
  '';
}
