overlay: {
  config,
  lib,
  pkgs,
  ...
}: let
  cfg = config.services.oo7Desktop;
  useCosmicGreeter = cfg.cosmicGreeterIntegration;
  tpmEnabled = cfg.tpmHelperPackage != null;
  pamOo7 = pkgs.oo7-pam.override {tpmHelper = cfg.tpmHelperPackage;};

  mkPamOo7Rule = order: {
    enable = lib.mkForce true;
    order = lib.mkForce order;
    control = "optional";
    modulePath = lib.mkForce "${pamOo7}/lib/security/pam_oo7.so";
  };

  loginPamRules.rules = {
    # greetd includes the login stack. With TPM enabled, OS authentication
    # must succeed before oo7 records a checkpoint in this PAM handle.
    auth.unix.control = lib.mkForce (
      if tpmEnabled
      then "requisite"
      else "required"
    );
    auth.deny.enable = false;
    auth.oo7 = mkPamOo7Rule 13150;
    password.unix.control = lib.mkForce "required";
    password.oo7 = mkPamOo7Rule 10565;
    # Run after pam_systemd creates the runtime directory for the login helper.
    session.oo7 = mkPamOo7Rule 12100 // {settings.auto_start = true;};
  };
in {
  options.services.oo7Desktop = {
    enable = lib.mkEnableOption "the patched oo7 desktop keyring and NetworkManager secret agent";

    tpmHelperPackage = lib.mkOption {
      type = lib.types.nullOr lib.types.package;
      default = null;
      description = ''
        Optional package providing the compatible bin/provenance-oo7 broker.
        TPM handoff is supported only in authenticated greetd sessions. This
        option neither installs a broker service nor enrolls users.
      '';
    };

    cosmicGreeterIntegration = lib.mkOption {
      type = lib.types.bool;
      default = config.services.displayManager.cosmic-greeter.enable;
      defaultText = lib.literalExpression "config.services.displayManager.cosmic-greeter.enable";
      description = "Add oo7 to the COSMIC greeter PAM stack and bind the daemon to the COSMIC session.";
    };
  };

  config = lib.mkIf cfg.enable {
    nixpkgs.overlays = [overlay];
    services.oo7.enable = true;

    environment.systemPackages = [
      pkgs.oo7-nm-agent
      pamOo7
    ];

    systemd.user.services = {
      oo7-nm-agent = {
        description = "NetworkManager secret agent backed by oo7";
        after = ["oo7-daemon.service" "graphical-session-pre.target"];
        wants = ["oo7-daemon.service"];
        partOf = ["graphical-session.target"];
        wantedBy = ["graphical-session.target"];
        startLimitIntervalSec = 300;
        startLimitBurst = 5;
        environment.OO7_NM_OPENVPN_AUTH_DIALOG = "${pkgs.networkmanager-openvpn}/libexec/nm-openvpn-auth-dialog";
        serviceConfig = {
          ExecStart = lib.getExe pkgs.oo7-nm-agent;
          Restart = "on-failure";
          RestartSec = "10s";
        };
      };

      oo7-daemon = {
        # Preserve the unlocked in-memory keyring across NixOS switches.
        restartIfChanged = false;
        partOf = [
          (
            if useCosmicGreeter
            then "cosmic-session.target"
            else "graphical-session.target"
          )
        ];
        # Start after login PAM has handed off the secret.
        wantedBy = lib.mkForce ["graphical-session-pre.target"];
      };
    };

    security.pam.services =
      {
        login = loginPamRules;
        passwd.rules.password = {
          unix.control = lib.mkForce "required";
          oo7 = mkPamOo7Rule 10565;
        };
      }
      // lib.optionalAttrs useCosmicGreeter {cosmic-greeter = loginPamRules;};
  };
}
