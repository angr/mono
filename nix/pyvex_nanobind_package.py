"""Finish pyvex_build_system.py's rewrite for a nanobind pyvex: package the prebuilt module, drop nanobind.

pyvex-native has already run the CMake build that needs nanobind, and pypa's build checks the build
requirements it is given, so the requirement goes. The extension module and its stub ship in the package.
"""

from pathlib import Path

import tomlkit
from packaging.requirements import Requirement
from packaging.utils import canonicalize_name

MODULE_FILES = ["_pyvex.abi3.so", "_pyvex.pyi"]


def rewrite(text: str) -> str:
    document = tomlkit.parse(text)
    build = document.get("build-system", {})
    if build.get("build-backend") != "setuptools.build_meta":
        raise ValueError("run pyvex_build_system.py first: the backend is not setuptools.build_meta")
    requirements = build["requires"]
    nanobind = [item for item in requirements if canonicalize_name(Requirement(item).name) == "nanobind"]
    if len(nanobind) != 1:
        raise ValueError("pyvex needs exactly one nanobind build requirement in the nanobind layout")
    requirements.remove(nanobind[0])
    package_data = document["tool"]["setuptools"]["package-data"]["pyvex"]
    if any(name in package_data for name in MODULE_FILES):
        raise ValueError("pyvex already lists the extension module as package data")
    package_data.extend(MODULE_FILES)
    return tomlkit.dumps(document)


if __name__ == "__main__":
    path = Path("pyproject.toml")
    path.write_text(rewrite(path.read_text(encoding="utf-8")), encoding="utf-8")
