"""Check how the Nix recipe tells pyvex's two C bindings apart and packages the nanobind one."""

import shutil
import subprocess
import tempfile
import tomllib
import unittest
from pathlib import Path

from test_nix_pyvex_recipe import DYNAMIC_PROJECT, helper_python

WORKSPACE = Path(__file__).resolve().parents[2]
BUILD_SYSTEM = WORKSPACE / "nix/pyvex_build_system.py"
NANOBIND_PACKAGE = WORKSPACE / "nix/pyvex_nanobind_package.py"
LAYOUT = WORKSPACE / "nix/pyvex-layout.nix"

# What angr/pyvex 772960cb changed in pyproject.toml: cffi out, nanobind in.
NANOBIND_PROJECT = DYNAMIC_PROJECT.replace(
    "\"cffi >= 1.0.3;implementation_name == 'cpython'\"]", '"nanobind >= 3.0"]'
).replace("\"bitstring<5\", \"cffi>=1.0.3;implementation_name == 'cpython'\"]", '"bitstring<5"]')

CFFI_CMAKE = """add_custom_command(
    OUTPUT ${CMAKE_SOURCE_DIR}/pyvex/vex_ffi.py
    COMMAND ${Python3_EXECUTABLE} ${CMAKE_SOURCE_DIR}/make_ffi.py ${CMAKE_SOURCE_DIR}/vex/pub
)
"""
NANOBIND_CMAKE = """find_package(nanobind CONFIG REQUIRED)
nanobind_add_module(_pyvex STABLE_ABI NB_STATIC
    pyvex_c/pyvex_python.cpp
    ${CMAKE_BINARY_DIR}/pyvex_tables.c
)
"""


class NanobindPackageTest(unittest.TestCase):
    """pyvex_nanobind_package.py, run after pyvex_build_system.py as the recipe runs them."""

    @classmethod
    def setUpClass(cls):
        cls.python = helper_python()
        if cls.python is None:
            raise unittest.SkipTest("no interpreter with tomlkit and packaging; see test_nix_pyvex_recipe")

    def run_helpers(self, text, *, fails=False):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "pyproject.toml"
            path.write_text(text, encoding="utf-8")
            first = subprocess.run([self.python, "-P", str(BUILD_SYSTEM)], cwd=directory,
                                   capture_output=True, text=True, check=False)
            self.assertEqual(first.returncode, 0, first.stderr)
            rewritten = path.read_text(encoding="utf-8")
            done = subprocess.run([self.python, "-P", str(NANOBIND_PACKAGE)], cwd=directory,
                                  capture_output=True, text=True, check=False)
            if fails:
                self.assertNotEqual(done.returncode, 0)
                self.assertIn("ValueError:", done.stderr)
                self.assertEqual(path.read_text(encoding="utf-8"), rewritten)
            else:
                self.assertEqual(done.returncode, 0, done.stderr)
            return path.read_text(encoding="utf-8")

    def test_nanobind_requirement_dropped_and_module_packaged(self):
        self.assertIn('"nanobind >= 3.0"', NANOBIND_PROJECT)
        self.assertNotIn("cffi", NANOBIND_PROJECT)
        after = tomllib.loads(self.run_helpers(NANOBIND_PROJECT))
        self.assertEqual(after["build-system"]["requires"], ["setuptools"])
        self.assertEqual(after["tool"]["setuptools"]["package-data"]["pyvex"],
                         ["py.typed", "lib/*", "include/*", "include/*/*", "_pyvex.abi3.so", "_pyvex.pyi"])
        self.assertEqual(after["project"]["dependencies"], ["bitstring<5"])

    def test_cffi_project_is_refused(self):
        self.run_helpers(DYNAMIC_PROJECT, fails=True)

    def test_two_nanobind_requirements_are_refused(self):
        self.run_helpers(NANOBIND_PROJECT.replace('"nanobind >= 3.0"]', '"nanobind >= 3.0", "nanobind"]'),
                         fails=True)


# nixpkgs' lib at the flake.lock pin, which is what nix/default.nix evaluates with.
LIB = (
    "import ((builtins.fetchTree (builtins.fromJSON (builtins.readFile "
    f"{WORKSPACE}/flake.lock)).nodes.nixpkgs.locked) + \"/lib\")"
)


@unittest.skipIf(shutil.which("nix-instantiate") is None, "nix-instantiate is not on PATH")
class PyvexLayoutTest(unittest.TestCase):
    """nix/pyvex-layout.nix decides from the files in the tree and refuses a shape it does not know."""

    def layout(self, files):
        with tempfile.TemporaryDirectory() as directory:
            for name, text in files.items():
                path = Path(directory) / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text, encoding="utf-8")
            return subprocess.run(
                ["nix-instantiate", "--eval", "--strict", "--json", "-E",
                 f"import {LAYOUT} ({LIB}) {directory}"],
                capture_output=True, text=True, check=False,
            )

    def assert_layout(self, files, expected):
        done = self.layout(files)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(done.stdout.strip(), f'"{expected}"')

    def assert_refused(self, files):
        done = self.layout(files)
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("pyvex's C binding changed shape", done.stderr)
        self.assertIn("teach it the new one", done.stderr)

    CFFI = {"CMakeLists.txt": CFFI_CMAKE, "make_ffi.py": "", "pyvex_c/pyvex.c": ""}
    NANOBIND = {"CMakeLists.txt": NANOBIND_CMAKE, "gen_native_tables.py": "",
                "pyvex_c/pyvex_python.cpp": ""}

    def test_both_layouts(self):
        self.assert_layout(self.CFFI, "cffi")
        self.assert_layout(self.NANOBIND, "nanobind")

    def test_unknown_shapes_are_refused(self):
        for name, files in (
            ("cffi without make_ffi.py", {"CMakeLists.txt": CFFI_CMAKE}),
            ("cmake runs both", {**self.CFFI, "CMakeLists.txt": CFFI_CMAKE + NANOBIND_CMAKE}),
            ("nanobind with make_ffi.py left", {**self.NANOBIND, "make_ffi.py": ""}),
            ("nanobind without the binding source", {k: v for k, v in self.NANOBIND.items()
                                                     if k != "pyvex_c/pyvex_python.cpp"}),
            ("nanobind without the table generator", {k: v for k, v in self.NANOBIND.items()
                                                      if k != "gen_native_tables.py"}),
            ("another module name", {**self.NANOBIND,
                                     "CMakeLists.txt": NANOBIND_CMAKE.replace("_pyvex STABLE", "_vex STABLE")}),
            ("no CMakeLists.txt", {"make_ffi.py": ""}),
        ):
            with self.subTest(name):
                self.assert_refused(files)


if __name__ == "__main__":
    unittest.main()
