# How an angr tree builds its unicorn glue library, read from the tree itself.
#
#   "make"          native/unicornlib/Makefile, run by build_unicornlib() in
#                   setup.py. Everything before angr/angr#7958.
#   "cmake-setup"   native/unicornlib/CMakeLists.txt, configured by
#                   build_unicornlib() in setup.py with PYVEX_INCLUDE_PATH and
#                   PYVEX_LIB_PATH. angr/angr#7958 until angr/angr#7960.
#   "scikit-build"  the same CMake project as the build backend
#                   (scikit-build-core), finding pyvex by importing it, with no
#                   build step left in setup.py. From angr/angr#7960.
#   "nanobind"      the same backend and the same pyvex import, but the CMake
#                   project builds a Python extension module with nanobind
#                   (nanobind_add_module) and writes its type stub; Python
#                   imports it as angr.unicornlib instead of opening a library
#                   with ctypes. From angr/angr#7979.
#
# native.nix builds the library and python.nix puts it into the package; both
# ask this file, so they cannot disagree. Any other shape stops evaluation:
# a build that quietly leaves unicornlib out disables Unicorn at run time.
lib: angrSrc:

let
  has = p: builtins.pathExists (angrSrc + "/" + p);
  read = p: if has p then builtins.readFile (angrSrc + "/" + p) else "";

  setup = read "setup.py";
  pyproject = read "pyproject.toml";
  cmakeLists = read "native/unicornlib/CMakeLists.txt";

  setupBuildsIt = lib.hasInfix "def build_unicornlib():\n" setup;
  skbuildBackend = lib.hasInfix ''build-backend = "scikit_build_core.setuptools.build_meta"'' pyproject;
  cmakeTakesPyvexPaths = lib.hasInfix "\${PYVEX_LIB_PATH}" cmakeLists;
  cmakeImportsPyvex = lib.hasInfix "import pathlib, pyvex;" cmakeLists;
  cmakeBuildsNanobindModule = lib.hasInfix "nanobind_add_module(unicornlib " cmakeLists;
  cmakeMentionsNanobind = lib.hasInfix "nanobind" cmakeLists;
in
if has "native/unicornlib/Makefile" && setupBuildsIt then
  "make"
else if setupBuildsIt && cmakeTakesPyvexPaths then
  "cmake-setup"
else if !setupBuildsIt && skbuildBackend && cmakeImportsPyvex && !cmakeMentionsNanobind then
  "scikit-build"
else if !setupBuildsIt && skbuildBackend && cmakeImportsPyvex && cmakeBuildsNanobindModule then
  "nanobind"
else
  throw (
    "angr's unicornlib build changed shape: "
    + "Makefile ${if has "native/unicornlib/Makefile" then "present" else "absent"}, "
    + "build_unicornlib() in setup.py ${if setupBuildsIt then "present" else "absent"}, "
    + "scikit-build-core backend ${if skbuildBackend then "present" else "absent"}, "
    + "CMakeLists.txt ${
      if !has "native/unicornlib/CMakeLists.txt" then
        "absent"
      else
        "present, uses \${PYVEX_LIB_PATH}: ${if cmakeTakesPyvexPaths then "yes" else "no"}, "
        + "finds pyvex with \"import pathlib, pyvex;\": ${if cmakeImportsPyvex then "yes" else "no"}, "
        + "mentions nanobind: ${if cmakeMentionsNanobind then "yes" else "no"}, "
        + "builds the module with \"nanobind_add_module(unicornlib \": ${
          if cmakeBuildsNanobindModule then "yes" else "no"
        }"
    }. "
    + "mono's nix/unicornlib-layout.nix knows make, cmake-setup, scikit-build and nanobind; "
    + "teach it the new one rather than building angr without Unicorn"
  )
