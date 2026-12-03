# pycparser selected from the requirement in the angr source tree.
#
# Each angr snapshot pins its own pycparser: historical ones declare the broad
# ~=3.0 range and keep the previous package, snapshots before angr#7883 pin
# ~=3.11.0 because pycparser 3.12 broke angr's parser, and angr#7883 moved to
# ~=3.12.0 once angr's parser handled 3.12.
{
  lib,
  pythonPackages,
  previous,
  angrSource,
}:

let
  packages = {
    "3.0.0" = previous;
    "3.11.0" = pythonPackages.buildPythonPackage {
      pname = "pycparser";
      version = "3.11";
      pyproject = true;

      src = pythonPackages.fetchPypi {
        pname = "pycparser";
        version = "3.11";
        hash = "sha256-2HXwnDUH0A4aug7sxtytwTUvMP/wnca/8vHCk16Xwrw=";
      };

      build-system = [ pythonPackages.setuptools ];
      doCheck = false;
      pythonImportsCheck = [ "pycparser" ];

      meta = {
        description = "C parser in Python";
        homepage = "https://github.com/eliben/pycparser";
        license = lib.licenses.bsd3;
      };
    };
    "3.12.0" = pythonPackages.buildPythonPackage {
      pname = "pycparser";
      version = "3.12";
      pyproject = true;

      src = pythonPackages.fetchPypi {
        pname = "pycparser";
        version = "3.12";
        hash = "sha256-8DOHh36rgs4Bu9/QunJS7lWpCxxwjVEp4s6RVHXPHbY=";
      };

      build-system = [ pythonPackages.setuptools ];
      doCheck = false;
      pythonImportsCheck = [ "pycparser" ];

      meta = {
        description = "C parser in Python";
        homepage = "https://github.com/eliben/pycparser";
        license = lib.licenses.bsd3;
      };
    };
  };
  version = (import ./check-pins.nix lib).selectPython {
    component = "angr";
    project = builtins.fromTOML (builtins.readFile (angrSource + "/pyproject.toml"));
    dependency = "pycparser";
    # Preserve the oldest compatible package for historical source trees.
    versions = lib.sort lib.versionOlder (builtins.attrNames packages);
  };
in
packages.${version}
