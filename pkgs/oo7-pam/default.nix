{
  cargo,
  coreutils,
  meson,
  ninja,
  oo7,
  oo7-server,
  pam,
  pkg-config,
  rustPlatform,
  rustc,
  stdenv,
  systemdLibs,
  tpmHelper ? null,
}:
stdenv.mkDerivation (finalAttrs: {
  pname = "oo7-pam";
  inherit (oo7) version src cargoDeps;

  sourceRoot = "${finalAttrs.src.name or "source"}/pam";
  cargoRoot = "../";

  strictDeps = true;
  __structuredAttrs = true;
  separateDebugInfo = true;

  nativeBuildInputs = [
    pkg-config
    meson
    ninja
    rustPlatform.cargoSetupHook
    rustc
    cargo
  ];

  buildInputs = [
    pam
    systemdLibs
  ];

  patches = [
    ./synchronous-session-handoff.patch
  ];
  patchFlags = ["-p2"];

  postPatch = ''
    cp ${./tpm-session.rs} src/tpm.rs
    substituteInPlace src/tpm.rs \
      --replace-fail '@tpmHelper@' '${
      if tpmHelper == null
      then ""
      else "${tpmHelper}/bin/provenance-oo7"
    }' \
      --replace-fail '@timeout@' '${coreutils}/bin/timeout'
    substituteInPlace src/ffi.rs \
      --replace-fail 'unsafe extern "C" {' '#[link(name = "pam")]
    unsafe extern "C" {'
    substituteInPlace src/socket.rs \
      --replace-fail '/usr/libexec/oo7-daemon-login' '${oo7-server}/libexec/oo7-daemon-login'
  '';

  meta = {
    inherit
      (oo7.meta)
      homepage
      changelog
      license
      maintainers
      platforms
      ;
    description = "${oo7.meta.description} (PAM module)";
  };
})
