# How a pyvex tree binds its C library to Python, read from the tree itself.
#
#   "cffi"      make_ffi.py turns the C headers into pyvex/vex_ffi.py, and
#               pyvex/native.py dlopens libpyvex through cffi. Everything
#               before angr/pyvex 772960cb ("Reimplement C bindings with
#               nanobind").
#   "nanobind"  CMake builds the extension module pyvex._pyvex with nanobind
#               beside libpyvex, from pyvex_c/pyvex_python.cpp and the tables
#               gen_native_tables.py writes. From 772960cb.
#
# native.nix builds the native part and python.nix packages it; both ask this
# file, so they cannot disagree. Any other shape stops evaluation: a pyvex
# that builds but cannot lift is worse than no build.
lib: pyvexSrc:

let
  # A string, so that a path literal keeps its "/": `/x + "/"` is `/x`.
  at = p: toString pyvexSrc + "/" + p;
  has = p: builtins.pathExists (at p);
  read = p: if has p then builtins.readFile (at p) else "";

  cmakeLists = read "CMakeLists.txt";

  cmakeRunsMakeFfi = lib.hasInfix "make_ffi.py" cmakeLists;
  cmakeFindsNanobind = lib.hasInfix "find_package(nanobind" cmakeLists;
  cmakeBuildsModule = lib.hasInfix "nanobind_add_module(_pyvex" cmakeLists;
in
if has "make_ffi.py" && cmakeRunsMakeFfi && !cmakeFindsNanobind then
  "cffi"
else if
  !has "make_ffi.py"
  && cmakeFindsNanobind
  && cmakeBuildsModule
  && has "pyvex_c/pyvex_python.cpp"
  && has "gen_native_tables.py"
then
  "nanobind"
else
  throw (
    "pyvex's C binding changed shape: "
    + "make_ffi.py ${if has "make_ffi.py" then "present" else "absent"}, "
    + "CMakeLists.txt runs make_ffi.py: ${if cmakeRunsMakeFfi then "yes" else "no"}, "
    + "finds nanobind: ${if cmakeFindsNanobind then "yes" else "no"}, "
    + "builds the module _pyvex: ${if cmakeBuildsModule then "yes" else "no"}, "
    + "pyvex_c/pyvex_python.cpp ${if has "pyvex_c/pyvex_python.cpp" then "present" else "absent"}, "
    + "gen_native_tables.py ${if has "gen_native_tables.py" then "present" else "absent"}. "
    + "mono's nix/pyvex-layout.nix knows cffi and nanobind; "
    + "teach it the new one rather than building a pyvex that cannot lift"
  )
