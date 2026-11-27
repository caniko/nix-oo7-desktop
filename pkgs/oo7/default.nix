{
  crane,
  oo7-src,
}: final: prev: let
  version = "0.6.0-alpha-04c44e14";
  patchedSrc = final.applyPatches {
    name = "source";
    src = oo7-src;
    patches = [
      ./secret-service-content-type-parameters.patch
      ./tpm-session-handoff.patch
    ];
  };
  oo7 = prev.oo7.overrideAttrs (old: {
    inherit version;
    src = patchedSrc;
    cargoDeps = final.rustPlatform.fetchCargoVendor {
      src = patchedSrc;
      hash = "sha256-d43oH86tZpa4bVWl2cCUa4k0vVxRdI3j74DQ87jW+WE=";
    };
    meta =
      old.meta
      // {
        changelog = "https://github.com/linux-credentials/oo7/commit/${oo7-src.rev}";
      };
  });
  oo7-server = (prev.oo7-server.override {inherit oo7;}).overrideAttrs (_: {
    sourceRoot = "source/server";
  });
in {
  inherit oo7 oo7-server;

  oo7-nm-agent = final.callPackage ../../oo7-nm-agent {
    craneLib = crane.mkLib final;
  };

  oo7-pam = final.callPackage ../oo7-pam {
    inherit oo7 oo7-server;
  };

  oo7-portal = (prev.oo7-portal.override {inherit oo7;}).overrideAttrs (_: {
    sourceRoot = "source/portal";
  });
}
