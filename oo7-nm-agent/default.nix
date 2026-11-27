{
  craneLib,
  dbus,
  lib,
  pkg-config,
}:
craneLib.buildPackage {
  pname = "oo7-nm-agent";
  version = "0.1.0";
  src = lib.fileset.toSource {
    root = ./.;
    fileset = lib.fileset.unions [
      ./Cargo.toml
      ./Cargo.lock
      ./src
    ];
  };

  strictDeps = true;

  cargoExtraArgs = "--locked";
  doCheck = true;

  nativeBuildInputs = [pkg-config];
  buildInputs = [dbus];

  meta = {
    description = "NetworkManager secret agent that stores secrets in oo7";
    license = lib.licenses.mit;
    platforms = lib.platforms.linux;
    mainProgram = "oo7-nm-agent";
  };
}
