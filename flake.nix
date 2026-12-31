{
  description = "angr/mono (EXPERIMENT): the angr components built and tested from a single tree";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/6b5e5b7a6631f065bf6908986990b37d845f847f";

    # angr's function and type definitions: ~200 MB of generated JSON.
    angr-data = {
      url = "github:angr/angr-data/3d9f983b25feeacc8e18f0f0f3ad8f443c5f61ce";
      flake = false;
    };

    # Official Rust toolchains, for an angr tree that declares a compiler newer
    # than nixpkgs' (nix/rust-toolchain.nix). Only its files are used, so it is
    # not taken as a flake and brings no second nixpkgs.
    rust-overlay = {
      url = "github:oxalica/rust-overlay/dc0ed2f6afc305ab037ef68366c83e51af2ad3bf";
      flake = false;
    };
  };

  outputs =
    {
      self,
      nixpkgs,
      angr-data,
      rust-overlay,
    }:
    let
      inherit (nixpkgs) lib;
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "aarch64-darwin"
      ];
      forAllSystems = lib.genAttrs systems;

      pythonOverlay =
        pkgs:
        import ./nix/python-overlay.nix {
          inherit (pkgs) lib;
          src = self;
          angrDataSrc = angr-data;
          rustOverlay = rust-overlay;
        };

      overlay = final: prev: {
        pythonPackagesExtensions = prev.pythonPackagesExtensions ++ [ (pythonOverlay final) ];
      };

      pkgsFor =
        system:
        import nixpkgs {
          inherit system;
          overlays = [ overlay ];
        };

      # Python 3.12 matches the angr development shell; upstream supports 3.12-3.14.
      pythonFor = pkgs: pkgs.python312;

      # `nix run` needs to know which of the environment's several dozen
      # executables is the point of it.
      named =
        program: env:
        env.overrideAttrs (old: {
          meta = (old.meta or { }) // {
            mainProgram = program;
          };
        });

      # What `nix run github:angr/mono` gives you: angr and its optional
      # engines, nothing test-related.
      runtimeEnvFor =
        pkgs:
        named "angr" (
          (pythonFor pkgs).withPackages (p: [
            p.angr
            p.unicorn
          ])
        );

      # What CI runs the component suites in. Kept apart from the runtime
      # environment so the default closure stays lean.
      # `pkgs` as well as the package set: tracer's shellphish-qemu is a
      # prebuilt wheel published only for x86_64 Linux, so the eighteen angr
      # tests it gates run on the system the Nix lane uses and report as
      # skips elsewhere -- which is what upstream does too.
      testPackagesFor =
        pkgs: p:
        [
          p.angr
          p.unicorn
          # angr's `llm` extra: tests/llm and tests/mcp are part of the suite,
          # so the packages they import are part of the environment.
          p.pydantic-ai
          p.mcp
          p.fastmcp
          # Twenty-one of angr's tests are behind `skipUnless(pysoot)` and
          # they skipped here while pysoot sat in the tree unpackaged, which
          # is the failure mode importing it was meant to remove.
          p.pysoot
          p.claripy
          # The dependents whose own suites run here. Upstream tests every
          # transitive dependent of a changed component; without these, a
          # claripy change is tried against angr and angr-management only.
          p.angr-platforms
          p.angrop
          p.pytest
          p.pytest-xdist
          p.pytest-timeout
          p.pytest-forked
          p.pytest-split
          p.keystone-engine
          p.sqlalchemy
          p.pydantic
        ]
        ++ lib.optionals (pkgs.stdenv.hostPlatform.system == "x86_64-linux") [ p.tracer ];

      # angr-management and its suite. Apart again: pulling Qt into the core
      # test environment would grow the closure the other six suites carry for
      # a dependency none of them import.
      guiPackages = p: [
        p.angr-management
        p.unicorn
        # angr-management's MCP suite skips itself unless fastmcp and uvicorn
        # are importable -- the 29 in tests/test_mcp_server.py plus one in
        # test_main_window.py, which looked like they ran and did not.
        p.pydantic-ai
        p.mcp
        p.fastmcp
        p.uvicorn
        p.pytest
        p.pytest-xdist
        p.pytest-timeout
        p.pytest-split
      ];

      # The build backends, so `ci/dev-setup.sh` can rebuild a component from
      # the source tree in place instead of through a Nix rebuild.
      buildPackages = p: [
        p.pip
        p.setuptools
        p.setuptools-rust
        p.scikit-build-core
        p.cffi
        p.nanobind
        p.grpcio-tools
        p.protobuf
        p.wheel
        p.editables
        p.pathspec
      ];

      # nixpkgs' qtawesome is Linux-only at this pin, so angr-management and
      # everything that carries it exist only where it can be built. The other
      # six components are fine everywhere the flake claims.
      hasGui = pkgs: pkgs.stdenv.hostPlatform.isLinux;

      testEnvFor = pkgs: (pythonFor pkgs).withPackages (testPackagesFor pkgs);
      guiEnvFor = pkgs: named "angr-management" ((pythonFor pkgs).withPackages guiPackages);
      devEnvFor =
        pkgs:
        (pythonFor pkgs).withPackages (
          p: testPackagesFor pkgs p ++ lib.optionals (hasGui pkgs) (guiPackages p) ++ buildPackages p
        );
    in
    {
      lib.mkPackages = import ./nix;
      overlays.default = overlay;

      # nix fmt
      formatter = forAllSystems (system: (pkgsFor system).nixfmt-rfc-style);

      packages = forAllSystems (
        system:
        let
          pkgs = pkgsFor system;
          ps = (pythonFor pkgs).pkgs;
        in
        {
          default = runtimeEnvFor pkgs;
          angr = runtimeEnvFor pkgs;
          test-env = testEnvFor pkgs;

          angr-lib = ps.angr;
          cle-lib = ps.cle;
          claripy-lib = ps.claripy;
          pyvex-lib = ps.pyvex;
          archinfo-lib = ps.archinfo;
          pypcode-lib = ps.pypcode;
          angr-data-lib = ps.angr-data;
          inherit (ps.monoNative)
            pyvex-native
            unicornlib
            rustylib
            pypcode-native
            pypcode-sla
            ;
          inherit (ps.monoResources) flirt-signatures library-docs;

        }
        // lib.optionalAttrs (hasGui pkgs) {
          gui-env = guiEnvFor pkgs;
          angr-management = guiEnvFor pkgs;
          angr-management-lib = ps.angr-management;
        }
      );

      legacyPackages = forAllSystems (
        system:
        let
          pkgs = pkgsFor system;
        in
        {
          pythonPackages = (pythonFor pkgs).pkgs;
          python = pythonFor pkgs;
        }
      );

      devShells = forAllSystems (
        system:
        let
          pkgs = pkgsFor system;
        in
        {
          # nix develop .#test --command pytest ...
          test = pkgs.mkShell {
            packages = [
              (testEnvFor pkgs)
              pkgs.binutils
              # pysoot starts a JVM through jpype. Both halves are needed and
              # neither belongs in the package: pysoot runs `java` off PATH,
              # and jpype ignores that lookup entirely -- it has its own
              # finder that reads JAVA_HOME and otherwise cannot find
              # libjvm.so. Patching the two lookups into the derivation was
              # the first attempt and it broke pysoot's own
              # test_no_java_on_path, which clears the environment and
              # expects the lookup to fail. Upstream supplies both the same
              # way, with actions/setup-java.
              pkgs.jdk
            ]
            ++ lib.optionals pkgs.stdenv.hostPlatform.isLinux [ pkgs.gcc ];
            env = {
              JAVA_HOME = pkgs.jdk.home;
            }
            // lib.optionalAttrs (pkgs.stdenv.hostPlatform.system == "x86_64-linux") {
              # tracer runs 32-bit ELFs under shellphish-qemu, and they are
              # dynamically linked: without a 32-bit loader qemu stops at
              # `Could not open '/lib/ld-linux.so.2'`, the trace comes back
              # empty, and test_runner fails its `len(r.trace) > 100`. On a
              # distribution that is `libc6:i386`; upstream's CI image has it
              # already. Here it is a store path, named the way qemu-user
              # expects to be told.
              QEMU_LD_PREFIX = "${pkgs.pkgsi686Linux.glibc}";
            };
          };

          # Everything needed to hack on the tree itself.
          default = pkgs.mkShell {
            packages = [
              (devEnvFor pkgs)
              pkgs.binutils
              pkgs.cmake
              pkgs.ninja
              pkgs.git
              pkgs.jq
            ]
            # The compiler the extension is built with. CI runs cargo fmt and
            # clippy over angr's extension; a dev shell that cannot is a dev
            # shell that finds out on the PR.
            ++ (
              let
                toolchain = (pythonFor pkgs).pkgs.monoNative.rustylib.rustToolchain;
              in
              if toolchain != null then
                [ toolchain ]
              else
                [
                  pkgs.cargo
                  pkgs.rustc
                  pkgs.rustfmt
                  pkgs.clippy
                ]
            )
            ++ lib.optionals pkgs.stdenv.hostPlatform.isLinux [ pkgs.gcc ];
            shellHook = ''
              echo "angr/mono dev shell."
              echo "  ci/dev-setup.sh       editable installs of every component in .venv"
              echo "  ci/run-suite.sh cle   one component's suite"
            '';
          };
        }
        // lib.optionalAttrs (hasGui pkgs) {
          # nix develop .#gui --command pytest ... -- what the angr-management
          # suite runs in.
          gui = pkgs.mkShell {
            packages = [
              (guiEnvFor pkgs)
              pkgs.binutils
            ];
          };
        }
      );

      checks = forAllSystems (
        system:
        let
          pkgs = pkgsFor system;
          env = self.packages.${system}.angr;
          runPython =
            name: script: args:
            pkgs.runCommand name { nativeBuildInputs = [ env ]; } ''
              export HOME=$TMPDIR XDG_CONFIG_HOME=$TMPDIR XDG_CACHE_HOME=$TMPDIR XDG_DATA_HOME=$TMPDIR
              python3 ${script} ${args}
              touch $out
            '';
        in
        {
          pinned-dependencies =
            assert import ./nix/checks/pins.nix { inherit lib; };
            assert import ./nix/checks/rust-toolchain.nix { inherit lib; };
            assert import ./nix/checks/declared-dependencies.nix { inherit lib; };
            pkgs.runCommand "angr-pinned-dependencies" { } "touch $out";
          pyvex-build-metadata =
            pkgs.runCommand "pyvex-build-metadata"
              {
                nativeBuildInputs = [
                  (pkgs.python312.withPackages (p: [
                    p.tomlkit
                    p.packaging
                  ]))
                ];
              }
              ''
                mkdir -p ci/tests nix
                cp ${./ci/tests/test_nix_pyvex_recipe.py} ci/tests/test_nix_pyvex_recipe.py
                cp ${./ci/tests/test_nix_pyvex_nanobind.py} ci/tests/test_nix_pyvex_nanobind.py
                cp ${./nix/pyvex_build_system.py} nix/pyvex_build_system.py
                cp ${./nix/pyvex_nanobind_package.py} nix/pyvex_nanobind_package.py
                python3 -P -c 'import tomlkit, packaging'
                python3 -P -m unittest discover -v -s ci/tests -p 'test_nix_pyvex*.py'
                touch $out
              '';
          import-smoke =
            runPython "angr-import-smoke" ./nix/checks/import_smoke.py
              "${(pythonFor pkgs).pkgs.monoPinned.z3-solver.version} ${(pythonFor pkgs).pkgs.monoPinned.pycparser.version}";
          # The fixtures live in this repository now and deliberately do
          # not go into the flake -- half a gigabyte of them would land in
          # every closure and every cache upload. This check needs exactly
          # one 8.7 KB file, so that one file is content-addressed into the
          # store on its own. Nothing else in `binaries/` reaches Nix, and a
          # fixture change elsewhere cannot invalidate a build.
          fauxware-cfg =
            runPython "angr-fauxware-cfg" ./nix/checks/fauxware_cfg.py
              "${builtins.path {
                path = ./binaries/tests/x86_64/fauxware;
                name = "fauxware";
              }}";
        }
        // lib.optionalAttrs (hasGui pkgs) {
          resource-runtime =
            pkgs.runCommand "angr-management-resource-runtime"
              {
                nativeBuildInputs = [ (guiEnvFor pkgs) ];
              }
              ''
                export HOME=$TMPDIR XDG_CONFIG_HOME=$TMPDIR XDG_CACHE_HOME=$TMPDIR XDG_DATA_HOME=$TMPDIR
                export QT_QPA_PLATFORM=offscreen
                python3 -P ${./nix/checks/resource_runtime.py} --work-dir "$TMPDIR/resource-check"
                touch $out
              '';
        }
      );
    };
}
