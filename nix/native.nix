# The four compiled artifacts angr's runtime needs, each in its own derivation.
#
#   libpyvex.so           pyvex's C library and the vendored libVEX, and
#                         (nanobind layout) the extension module pyvex._pyvex
#   unicornlib.so         angr's unicorn engine glue, linked against libpyvex
#                         (nanobind layout: the extension module
#                         unicornlib.abi3.so and its stub unicornlib.pyi)
#   rustylib.abi3.so      angr's Rust extension (clarirs, icicle), linked against libz3
#   pypcode_native*.so    pypcode's nanobind extension, plus the sleigh compiler
#
# Each source filter keeps the artifact's build inputs so unrelated Python
# edits can reuse the native output. Package versions still affect derivation
# identities, and pypcode's version file is also a C++ input.
#
# `pypcode-sla` separately compiles the processor specifications with sleigh.
{
  pkgs,
  sources,
  python,
  z3-solver,
  rustOverlay,
}:

let
  inherit (pkgs) lib;
  inherit (import ./subtree.nix lib) subtree;

  angrSrc = sources.angr;
  pyvexSrc = sources.pyvex;
  pypcodeSrc = sources.pypcode;

  versionOf = import ./version.nix;
  checkPins = (import ./check-pins.nix lib).source;

  angrVersion = versionOf angrSrc "angr/__init__.py" "__version__";
  pyvexVersion = versionOf pyvexSrc "pyvex/__init__.py" "__version__";
  pypcodeVersion = versionOf pypcodeSrc "pypcode/__version__.py" "__version__";

  sharedLibraryExtension = pkgs.stdenv.hostPlatform.extensions.sharedLibrary;
  pyvexLibrary = "libpyvex${sharedLibraryExtension}";
  unicornLibrary = "unicornlib${sharedLibraryExtension}";

  z3LibraryDir = "${z3-solver}/${python.sitePackages}/z3/lib";

  unicornLayout = import ./unicornlib-layout.nix lib angrSrc;
  # Since pull request 6658 of angr/angr, CMakeLists.txt imports pyvex only when
  # PYVEX_DIR is not set, so that a cross build can name the target's pyvex.
  # Such a tree is given the pyvex-native store path through that variable and
  # its import is left alone; an older tree has the import replaced, as before.
  unicornTakesPyvexDir = lib.hasInfix "if(NOT PYVEX_DIR)\n" (
    builtins.readFile (angrSrc + "/native/unicornlib/CMakeLists.txt")
  );
  pythonWithNanobind = python.withPackages (ps: [ ps.nanobind ]);
  pyvexLayout = import ./pyvex-layout.nix lib pyvexSrc;
in
rec {

  # --------------------------------------------------------------- libpyvex --
  #
  # pyvex-layout.nix says from the tree which of the two bindings it has.
  pyvex-native = if pyvexLayout == "cffi" then pyvexNativeCffi else pyvexNativeNanobind;

  # CMake builds libVEX as a static library, links libpyvex.so against it,
  # generates vex/pub/libvex_guest_offsets.h with a host tool, copies the
  # public headers into pyvex/include, and runs make_ffi.py to emit
  # pyvex/vex_ffi.py.
  #
  # vex_ffi.py is a Python file and still belongs here: make_ffi.py derives it
  # from the C headers, so it is an output of the native build, not an input to
  # it. The Python derivation copies it in from this store path.
  pyvexNativeCffi = pkgs.stdenv.mkDerivation {
    pname = "pyvex-native";
    version = pyvexVersion;

    src = subtree pyvexSrc "pyvex-native-src" [
      "CMakeLists.txt"
      "pyvex_c"
      "vex"
      "make_ffi.py"
    ];

    nativeBuildInputs = [
      pkgs.cmake
      pkgs.ninja
      python
    ];

    # The custom commands write generated headers and vex_ffi.py back into the
    # source tree, and include_directories names pyvex/include, so those
    # directories have to exist. The unpacked source is a writable copy of the
    # store path, which is why this is safe here and would not be in a checkout.
    postPatch = ''
      mkdir -p pyvex/include pyvex/lib
    '';

    cmakeFlags = [
      "-DCMAKE_INSTALL_PREFIX=${placeholder "out"}"
      # CMakeLists references ${Python3_EXECUTABLE} with no find_package(Python3).
      # Under scikit-build-core that variable happens to be set; standalone it
      # expands to nothing, cmake execs make_ffi.py through /bin/sh, and the
      # build dies on `make_ffi.py: 10: Syntax error: "(" unexpected`.
      "-DPython3_EXECUTABLE=${python.withPackages (ps: [ ps.cffi ])}/bin/python3"
    ];

    postInstall = ''
      mkdir -p $out/lib $out/include
      mv $out/pyvex/lib/* $out/lib/
      mv $out/pyvex/vex_ffi.py $out/
      rm -rf $out/pyvex
      # cmake only *installs* libvex_guest_offsets.h. The rest of the public
      # header set is put in <source>/pyvex/include by the copy_headers custom
      # target, which has no install() rule, so take it from there -- unicornlib
      # fails on `libvex.h: No such file` otherwise. This runs in the cmake
      # build directory, one below the source root.
      cp -r ../pyvex/include/. $out/include/
    '';

    passthru.libraryFile = pyvexLibrary;
  };

  # The same CMake project, which now also builds the extension module
  # pyvex._pyvex with nanobind and writes its type stub `_pyvex.pyi` by
  # importing it. The module finds libpyvex through the RPATH `$ORIGIN/lib`, as
  # in a wheel: python.nix puts both into the package, the module beside
  # `lib/`. Here `pyvex/lib` links to `lib`, so the module resolves inside this
  # output as well. lib/ and include/ keep the layout unicornlib and
  # natives-all read.
  pyvexNativeNanobind = pkgs.stdenv.mkDerivation {
    pname = "pyvex-native";
    version = pyvexVersion;

    src = subtree pyvexSrc "pyvex-native-src" [
      "CMakeLists.txt"
      "pyvex_c"
      "vex"
      "gen_native_tables.py"
    ];

    nativeBuildInputs = [
      pkgs.cmake
      pkgs.ninja
      python
      python.pkgs.nanobind
    ];

    buildInputs = [ python ];

    # As above: the install rules and the header copy write into the source
    # tree's pyvex/ directory.
    postPatch = ''
      mkdir -p pyvex/include pyvex/lib
    '';

    cmakeFlags = [
      "-DCMAKE_INSTALL_PREFIX=${placeholder "out"}"
      "-DPython_EXECUTABLE=${python.withPackages (ps: [ ps.nanobind ])}/bin/python3"
      # find_package(nanobind CONFIG) has no hint of its own; under
      # scikit-build-core the nanobind package adds this directory.
      "-Dnanobind_DIR=${python.pkgs.nanobind}/${python.sitePackages}/nanobind/cmake"
      # What scikit-build-core passes for pyproject.toml's `py-api = "cp312"`:
      # with it STABLE_ABI takes effect and the module is `_pyvex.abi3.so`, as
      # in the published wheel; without it CMake builds a cpython-312 module.
      "-DSKBUILD_SABI_COMPONENT=Development.SABIModule"
    ];

    postInstall = ''
      mkdir -p $out/lib $out/include
      mv $out/pyvex/lib/* $out/lib/
      rmdir $out/pyvex/lib
      ln -s ../lib $out/pyvex/lib
      rm -r $out/pyvex/include
      test -f $out/pyvex/_pyvex.abi3.so
      test -f $out/pyvex/_pyvex.pyi
      cp -r ../pyvex/include/. $out/include/
    '';

    passthru.libraryFile = pyvexLibrary;
  };

  # ----------------------------------------------------------- unicornlib.so --
  #
  # angr builds it with make or, since angr/angr#7958, with CMake;
  # unicornlib-layout.nix says which from the tree. Either way it runs here on
  # its own against the pyvex-native store path, and python.nix copies the
  # result into the package.
  unicornlib =
    if unicornLayout == "make" then
      unicornlibMake
    else if unicornLayout == "nanobind" then
      unicornlibNanobind
    else
      unicornlibCMake;

  # angr/setup.py runs `make` in native/unicornlib with PYVEX_INCLUDE_PATH and
  # PYVEX_LIB_PATH pointing at the installed pyvex package. Here the same make
  # runs on its own against the pyvex-native store path.
  unicornlibMake = pkgs.stdenv.mkDerivation {
    pname = "angr-unicornlib";
    version = angrVersion;

    src = subtree angrSrc "angr-unicornlib-src" [ "native/unicornlib" ];
    sourceRoot = "angr-unicornlib-src/native/unicornlib";

    PYVEX_INCLUDE_PATH = "${pyvex-native}/include";
    PYVEX_LIB_PATH = "${pyvex-native}/lib";

    buildInputs = [ pyvex-native ];
    nativeBuildInputs = lib.optionals pkgs.stdenv.hostPlatform.isLinux [ pkgs.patchelf ];

    # The Makefile links -lpyvex out of PYVEX_LIB_PATH and writes no RPATH, so
    # the consumer would need LD_LIBRARY_PATH from whatever shell started it.
    # That is exactly the dependency this conversion is getting rid of: bake the
    # store path in.
    postBuild = lib.optionalString pkgs.stdenv.hostPlatform.isLinux ''
      patchelf --set-rpath "${pyvex-native}/lib" unicornlib.so
    '';

    installPhase = ''
      runHook preInstall
      mkdir -p $out/lib
      cp ${unicornLibrary} $out/lib/
      runHook postInstall
    '';

    passthru.libraryFile = unicornLibrary;
  };

  # The CMake project in native/unicornlib. Under "cmake-setup" setup.py passes
  # the pyvex paths as cache variables, so they are passed here the same way.
  # Under "scikit-build" CMakeLists.txt imports pyvex with the building
  # interpreter and takes <package>/lib and <package>/include; pyvex-native has
  # that same lib/ and include/ layout, so the import is replaced by its store
  # path, and the patch fails if the import it replaces is gone.
  #
  # CMake writes no install RPATH here (install(FILES) copies the build-tree
  # file), so the build RPATH is set to pyvex-native and the library is taken
  # from the build tree.
  unicornlibCMake = pkgs.stdenv.mkDerivation {
    pname = "angr-unicornlib";
    version = angrVersion;

    src = subtree angrSrc "angr-unicornlib-src" [ "native/unicornlib" ];
    sourceRoot = "angr-unicornlib-src/native/unicornlib";

    nativeBuildInputs = [
      pkgs.cmake
      pkgs.ninja
      python
    ];
    buildInputs = [ pyvex-native ];

    postPatch = lib.optionalString (unicornLayout == "scikit-build") ''
      python3 - <<'PATCH'
      import pathlib

      f = pathlib.Path("CMakeLists.txt")
      s = f.read_text()
      start = s.index("execute_process(\n")
      end = s.index("\n)\n", start) + 3
      block = s[start:end]
      assert "import pathlib, pyvex;" in block and "OUTPUT_VARIABLE PYVEX_DIR" in block, "angr's unicornlib no longer finds pyvex by importing it"
      s = s[:start] + 'set(PYVEX_DIR "${pyvex-native}")\n' + s[end:]
      f.write_text(s)
      PATCH
    '';

    # CMake compiles each source by its absolute path, which holds the build
    # directory, and assert() keeps that path in __FILE__. The directory is
    # random per build, so without this map no two builds give the same
    # library. make compiled relative paths and never had the problem.
    preConfigure = ''
      export NIX_CFLAGS_COMPILE="$NIX_CFLAGS_COMPILE -ffile-prefix-map=$NIX_BUILD_TOP=/build"
    '';

    cmakeFlags = [
      "-DCMAKE_SKIP_BUILD_RPATH=OFF"
      "-DCMAKE_BUILD_RPATH=${pyvex-native}/lib"
    ]
    ++ lib.optionals (unicornLayout == "cmake-setup") [
      "-DPYVEX_INCLUDE_PATH=${pyvex-native}/include"
      "-DPYVEX_LIB_PATH=${pyvex-native}/lib"
    ];

    installPhase = ''
      runHook preInstall
      mkdir -p $out/lib
      cp ${unicornLibrary} $out/lib/
      runHook postInstall
    '';

    passthru.libraryFile = unicornLibrary;
  };

  # Since angr/angr#7979 the same CMake project builds the Python extension
  # module angr.unicornlib with nanobind, as a stable-ABI module
  # (unicornlib.abi3.so), and writes its type stub unicornlib.pyi by importing
  # the module it just built. Upstream does both with the interpreter
  # scikit-build-core runs, which has nanobind and pyvex installed. Here:
  #
  # - nanobind is nixpkgs' (the one pyvex-native builds with), found by
  #   CMakeLists.txt's own `python -m nanobind --cmake_dir`.
  # - The pyvex import that finds <package>/lib and <package>/include is
  #   replaced by the pyvex-native store path, which has that layout, as for
  #   "scikit-build".
  # - The stub step's `import pyvex` is only there to load libpyvex before the
  #   module is imported. The module's build RPATH names pyvex-native/lib, so
  #   it loads libpyvex on its own and the step runs without a pyvex package;
  #   that keeps pyvex's Python sources (and archinfo, which pyvex imports) out
  #   of this derivation. The patch fails if either line it replaces is gone.
  #
  # The module keeps that build RPATH: install(FILES) copies the build-tree
  # file as it is. At run time `import pyvex` has already loaded a libpyvex
  # with the same soname, which the loader reuses.
  unicornlibNanobind = pkgs.stdenv.mkDerivation {
    pname = "angr-unicornlib";
    version = angrVersion;

    src = subtree angrSrc "angr-unicornlib-src" [ "native/unicornlib" ];
    sourceRoot = "angr-unicornlib-src/native/unicornlib";

    nativeBuildInputs = [
      pkgs.cmake
      pkgs.ninja
      pythonWithNanobind
    ];
    buildInputs = [
      python
      pyvex-native
    ];

    postPatch =
      if unicornTakesPyvexDir then
        ''
          python3 - <<'PATCH'
          import pathlib

          f = pathlib.Path("CMakeLists.txt")
          s = f.read_text()
          guard = s.index("if(NOT PYVEX_DIR)\n")
          block = s[guard : s.index("\nendif()\n", guard)]
          assert "import pathlib, pyvex;" in block and "OUTPUT_VARIABLE PYVEX_DIR" in block, "angr's unicornlib no longer skips its pyvex import when PYVEX_DIR is set"
          stub = '"import pyvex; from nanobind.stubgen import main; main()"'
          assert s.count(stub) == 1, "angr's unicornlib stub step no longer imports pyvex before stubgen"
          s = s.replace(stub, '"from nanobind.stubgen import main; main()"')
          f.write_text(s)
          PATCH
        ''
      else
        ''
          python3 - <<'PATCH'
          import pathlib

          f = pathlib.Path("CMakeLists.txt")
          s = f.read_text()
          find = s.index("import pathlib, pyvex;")
          start = s.rindex("execute_process(\n", 0, find)
          end = s.index("\n)\n", start) + 3
          block = s[start:end]
          assert "OUTPUT_VARIABLE PYVEX_DIR" in block, "angr's unicornlib no longer finds pyvex by importing it"
          s = s[:start] + 'set(PYVEX_DIR "${pyvex-native}")\n' + s[end:]
          stub = '"import pyvex; from nanobind.stubgen import main; main()"'
          assert s.count(stub) == 1, "angr's unicornlib stub step no longer imports pyvex before stubgen"
          s = s.replace(stub, '"from nanobind.stubgen import main; main()"')
          f.write_text(s)
          PATCH
        '';

    # See unicornlibCMake: CMake compiles by absolute path and assert() keeps
    # it in __FILE__.
    preConfigure = ''
      export NIX_CFLAGS_COMPILE="$NIX_CFLAGS_COMPILE -ffile-prefix-map=$NIX_BUILD_TOP=/build"
    '';

    cmakeFlags = [
      "-DCMAKE_SKIP_BUILD_RPATH=OFF"
      "-DCMAKE_BUILD_RPATH=${pyvex-native}/lib"
      "-DCMAKE_INSTALL_PREFIX=${placeholder "out"}"
      "-DPython_EXECUTABLE=${pythonWithNanobind}/bin/python3"
    ]
    ++ lib.optionals unicornTakesPyvexDir [ "-DPYVEX_DIR=${pyvex-native}" ];

    # install() puts the module and the stub in <prefix>/angr; lib/ is where
    # natives-all and python.nix look.
    postInstall = ''
      mkdir -p $out/lib
      mv $out/angr/unicornlib.abi3.so $out/angr/unicornlib.pyi $out/lib/
      rmdir $out/angr
    '';

    passthru.libraryFile = "unicornlib.abi3.so";
    passthru.stubFile = "unicornlib.pyi";
  };

  # ------------------------------------------------------- rustylib.abi3.so --
  #
  # setuptools-rust builds the angr.rustylib cdylib from the cargo workspace at
  # the checkout root. Here cargo runs directly, on a source tree filtered down
  # to the workspace manifests and the crates they name.
  #
  # cargoLock.lockFile keys the vendored dependencies to the selected Cargo.lock.
  # A separately maintained fixed-output hash could reuse another lockfile's
  # vendor output when the name and declared hash agree.
  #
  # rust-toolchain.nix picks the compiler from the tree's rust-toolchain.toml.
  # The file is read during evaluation and is not in `src`, so a channel that
  # nixpkgs' compiler serves leaves the derivation alone.
  rustylib =
    let
      rust = (import ./rust-toolchain.nix lib).platformFor {
        inherit pkgs rustOverlay;
        source = angrSrc;
      };
      src =
        assert checkPins "angr" angrSrc { z3-solver = z3-solver.version; };
        subtree angrSrc "angr-rustylib-src" [
          "Cargo.toml"
          "Cargo.lock"
          "native/angr"
          "native/clarirs-core"
          "native/clarirs-num"
          "native/clarirs-vsa"
          "native/clarirs-z3"
        ];
    in
    rust.rustPlatform.buildRustPackage {
      pname = "angr-rustylib";
      version = angrVersion;

      inherit src;

      cargoLock = {
        lockFile = src + "/Cargo.lock";
        # native/angr depends on three crates from the icicle-emu repository by
        # git revision. Letting builtins.fetchGit take them keeps the whole
        # vendor step keyed on Cargo.lock instead of on a hash we maintain.
        allowBuiltinFetchGit = true;
      };

      nativeBuildInputs = [ python ] ++ lib.optionals pkgs.stdenv.hostPlatform.isLinux [ pkgs.patchelf ];

      # pyo3's abi3-py312 does not link libpython, but the build script still
      # reads the ABI configuration out of an interpreter.
      PYO3_PYTHON = "${python}/bin/python3";

      # What angr/setup.py's configure_z3() does. z3-sys probes pkg-config
      # before honouring the override, and a system-wide Z3 of another version
      # would win -- the bindings are tied to one Z3 release.
      Z3_NO_PKG_CONFIG = "1";
      Z3_LIBRARY_PATH_OVERRIDE = z3LibraryDir;

      doCheck = false;

      # The cdylib installs as librustylib.so. Python imports it as
      # angr.rustylib, so it needs an extension-module suffix; `.abi3.so` is in
      # importlib.machinery.EXTENSION_SUFFIXES and says what the build is.
      #
      # z3-sys emits a link search path but no rpath, so upstream relies on
      # angr/_z3.py having already ctypes-loaded libz3 by the time the
      # extension is imported. Set the rpath instead and the extension resolves
      # on its own.
      postInstall = ''
        mkdir -p $out/lib
        if [ -f $out/lib/librustylib${sharedLibraryExtension} ]; then
          mv $out/lib/librustylib${sharedLibraryExtension} $out/lib/rustylib.abi3.so
        fi
      ''
      + lib.optionalString pkgs.stdenv.hostPlatform.isLinux ''
        patchelf --set-rpath "${z3LibraryDir}:$(patchelf --print-rpath $out/lib/rustylib.abi3.so)" \
          $out/lib/rustylib.abi3.so
      '';

      passthru.libraryFile = "rustylib.abi3.so";
      # The toolchain that built it, with its clippy and rustfmt; null when it
      # is nixpkgs' own.
      passthru.rustToolchain = rust.toolchain;
    };

  # ------------------------------------------------------- pypcode_native.so --
  #
  # pypcode's setup.py drives cmake, which builds the nanobind extension and the
  # sleigh compiler.
  pypcode-native = pkgs.stdenv.mkDerivation {
    pname = "pypcode-native";
    version = pypcodeVersion;

    src = subtree pypcodeSrc "pypcode-native-src" [
      "CMakeLists.txt"
      "pypcode/pypcode_native.cpp"
      # Not a mistake. pypcode_native.cpp does `#include "__version__.py"`
      # literally, so that Python file really is a native build input and a
      # version bump really does rebuild the extension.
      "pypcode/__version__.py"
      "pypcode/sleigh"
      "pypcode/zlib"
      "pypcode/thirdparty"
    ];

    nativeBuildInputs = [
      pkgs.cmake
      pkgs.ninja
      python
      python.pkgs.nanobind
    ];

    buildInputs = [ python ];

    cmakeFlags = [
      "-DCMAKE_INSTALL_PREFIX=${placeholder "out"}"
      "-DPython_EXECUTABLE=${python}/bin/python3"
    ];

    postInstall = ''
      mkdir -p $out/lib
      mv $out/pypcode_native*.so $out/lib/
    '';

    passthru.libraryFile = "pypcode_native.so";
  };

  # ------------------------------------------------------------- .sla files --
  #
  # `sleigh -a` compiles each processor's .slaspec into a .sla. The result is
  # 30 MB of data that the pypcode package loads at run time, and its only
  # inputs are the specifications and the compiler -- so it sits with the native
  # artifacts and not in the Python derivation, where every docstring change
  # would recompile it.
  pypcode-sla = pkgs.stdenv.mkDerivation {
    pname = "pypcode-sla";
    version = pypcodeVersion;

    src = subtree pypcodeSrc "pypcode-sla-src" [ "pypcode/processors" ];

    nativeBuildInputs = [ pypcode-native ];

    buildPhase = ''
      runHook preBuild
      mkdir -p $out
      cp -r pypcode/processors $out/processors
      chmod -R u+w $out/processors
      sleigh -a $out/processors
      runHook postBuild
    '';

    dontInstall = true;
  };
}
