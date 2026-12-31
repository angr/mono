# Which Rust compiler builds an angr tree, read from the tree's own
# rust-toolchain.toml. angr's CI builds with exactly the channel that file
# declares, and its crates may need it: smallvec 2.0.0 (pull request 8272 of
# angr/angr) needs rustc 1.100, which the pinned nixpkgs does not have.
#
# nixpkgs' compiler is kept for every channel it is known to build, so a tree
# that built before this file existed keeps the derivation it had. Every other
# channel gets the official toolchain from the pinned rust-overlay.
#
# The stdenv stays nixpkgs'. On x86_64-linux the official rustc links with its
# own lld, as in angr's CI; rust-overlay wraps it like nixpkgs' ld, so the
# library gets the same run path and hardening flags.
lib:
let
  # Channels newer than nixpkgs' rustc whose trees it builds anyway. Do not add
  # to this list: a new channel gets its own compiler. When the nixpkgs pin
  # moves past these, drop them.
  builtByNixpkgs = [
    "1.99"
    "1.100"
  ];

  # As in rustup, 1.101 is any 1.101.x and 1.101.0 is only itself.
  isRelease = channel: version: version == channel || lib.hasPrefix "${channel}." version;
in
rec {
  # The version the text of a rust-toolchain.toml declares.
  parse =
    text:
    let
      channel =
        (builtins.fromTOML text).toolchain.channel
          or (throw "angr's rust-toolchain.toml declares no toolchain.channel; teach nix/rust-toolchain.nix what it means");
    in
    if builtins.isString channel && builtins.match "[0-9]+\\.[0-9]+(\\.[0-9]+)?" channel != null then
      channel
    else
      throw "angr's rust-toolchain.toml declares the channel ${builtins.toJSON channel}, and nix/rust-toolchain.nix only knows <major>.<minor>[.<patch>]; teach it this form";

  # The version a tree declares, or null for a tree from before angr had the
  # file (2025-06-26).
  declared =
    source:
    let
      file = source + "/rust-toolchain.toml";
    in
    if builtins.pathExists file then parse (builtins.readFile file) else null;

  # The rust-overlay release for a declared version, or null for nixpkgs'
  # compiler: the newest release of that version, or the newest of all when
  # rust-overlay has none of it. `provided` is the version of nixpkgs' rustc and
  # `available` the stable releases rust-overlay has, which is only looked at
  # when needed.
  select =
    {
      channel,
      provided,
      available,
    }:
    let
      newest = versions: lib.last (lib.sort lib.versionOlder versions);
      matching = builtins.filter (isRelease channel) available;
    in
    if
      channel == null || lib.versionAtLeast provided channel || builtins.elem channel builtByNixpkgs
    then
      null
    else
      newest (if matching != [ ] then matching else available);

  # The Rust platform for the angr tree `source`, and the toolchain it was made
  # from: null when it is nixpkgs' own. The toolchain also has the clippy and
  # rustfmt of its release.
  platformFor =
    {
      pkgs,
      rustOverlay,
      source,
    }:
    let
      # Only `rust-bin` is taken from the overlay; `pkgs` itself stays as it is.
      rust-bin = (import rustOverlay (pkgs // { inherit rust-bin; }) pkgs).rust-bin;
      channel = declared source;
      release = select {
        inherit channel;
        provided = pkgs.rustPlatform.rust.rustc.version;
        available = builtins.filter (v: v != "latest") (builtins.attrNames rust-bin.stable);
      };
      toolchain = rust-bin.stable.${release}.minimal.override {
        extensions = [
          "clippy"
          "rustfmt"
        ];
      };
    in
    if release == null then
      {
        inherit (pkgs) rustPlatform;
        toolchain = null;
      }
    else
      lib.warnIfNot (isRelease channel release)
        "angr declares Rust ${channel}, which the pinned rust-overlay does not have; building with its newest, ${release}. Move the rust-overlay pin in flake.nix and flake.lock."
        {
          rustPlatform = pkgs.makeRustPlatform {
            cargo = toolchain;
            rustc = toolchain;
          };
          inherit toolchain;
        };
}
