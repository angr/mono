# Evaluation checks for nix/rust-toolchain.nix: which compiler a declared
# channel gets, and which declarations stop evaluation.
{ lib }:
let
  rust = import ../rust-toolchain.nix lib;
  reject = value: !(builtins.tryEval value).success;
  parse = channel: rust.parse "[toolchain]\nchannel = ${channel}\n";
  select =
    channel:
    rust.select {
      inherit channel;
      provided = "1.97.1";
      available = [
        "1.100.0"
        "1.100.1"
        "1.101.0"
        "1.101.2"
        "1.101.10"
        "1.96.0"
        "1.98.0"
        "1.99.0"
      ];
    };
  # nixpkgs' compiler is chosen without looking at the overlay at all.
  selectWithoutOverlay =
    channel:
    rust.select {
      inherit channel;
      provided = "1.97.1";
      available = throw "the overlay was read";
    };
in
assert parse ''"1.101"'' == "1.101";
assert parse ''"1.101.0"'' == "1.101.0";
assert reject (parse ''"stable"'');
assert reject (parse ''"nightly"'');
assert reject (parse ''"nightly-2026-12-01"'');
assert reject (parse ''"beta"'');
assert reject (parse ''"1"'');
assert reject (parse ''"1.101-x86_64-unknown-linux-gnu"'');
assert reject (parse "1.101");
assert reject (rust.parse "[toolchain]\npath = \"/opt/rust\"\n");
# A tree without the file.
assert rust.declared ./. == null;
assert selectWithoutOverlay null == null;
assert selectWithoutOverlay "1.87" == null;
assert selectWithoutOverlay "1.96" == null;
assert selectWithoutOverlay "1.97" == null;
assert selectWithoutOverlay "1.97.1" == null;
assert selectWithoutOverlay "1.99" == null;
assert selectWithoutOverlay "1.100" == null;
assert reject (selectWithoutOverlay "1.101");
# Any other channel gets its own compiler, the newest patch unless it names one.
assert select "1.98" == "1.98.0";
assert select "1.100.1" == "1.100.1";
assert select "1.101" == "1.101.10";
assert select "1.101.0" == "1.101.0";
# A release newer than the pinned overlay gets the newest one it has.
assert select "1.102" == "1.101.10";
assert select "1.101.11" == "1.101.10";
assert select "2.0" == "1.101.10";
true
