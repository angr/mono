# oxalica/rust-overlay at the flake.lock pin, for callers that do not pass the
# flake's own input. Nothing evaluates this, and so nothing fetches it, unless
# an angr tree declares a compiler that nixpkgs' does not stand in for
# (rust-toolchain.nix).
builtins.fetchTree (builtins.fromJSON (builtins.readFile ../flake.lock)).nodes.rust-overlay.locked
