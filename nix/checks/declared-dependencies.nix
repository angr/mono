# Behavioral evaluation checks: a dependency a tree adds is taken from its
# pyproject.toml, and nothing is added for a tree whose recipe lists them all.
{ lib }:
let
  declared = import ../declared-dependencies.nix lib;
  linux = {
    sys_platform = "linux";
    platform_system = "Linux";
    os_name = "posix";
    platform_machine = "x86_64";
    implementation_name = "cpython";
    platform_python_implementation = "CPython";
    python_version = "3.12";
    python_full_version = "3.12.13";
  };
  packaged = [
    "backports-zstd"
    "colorama"
    "pefile"
    "newdep"
  ];
  missingIn =
    environment: requirements: handled:
    declared.missing {
      inherit requirements handled environment;
      available = name: builtins.elem name packaged;
    };
  missing = missingIn linux;
  reject = value: !(builtins.tryEval (builtins.deepSeq value value)).success;
in
# cle's requirement since pull request 910 of angr/cle.
assert
  missing [ "backports.zstd~=1.0; python_version < '3.14' and sys_platform != 'emscripten'" ] [ ]
  == [ "backports-zstd" ];
# A listed or ignored name adds nothing, however it is spelled, and its marker
# is not read.
assert missing [ "Backports_Zstd>=1" ] [ "backports.zstd" ] == [ ];
assert missing [ "pefile; (a form nobody reads)" ] [ "pefile" ] == [ ];
# A marker that does not hold here.
assert missing [ "colorama;platform_system=='Windows'" ] [ ] == [ ];
assert missing [ "pefile; sys_platform == 'win32'" ] [ ] == [ ];
assert missing [ "newdep; python_version >= '3.14'" ] [ ] == [ ];
assert missing [ "newdep; python_version < '3.9' and sys_platform == 'linux'" ] [ ] == [ ];
assert missing [ "newdep; implementation_name != 'cpython'" ] [ ] == [ ];
# One that does. Versions compare as versions: 3.12 is newer than 3.9.
assert missing [ "newdep; python_version >= '3.9'" ] [ ] == [ "newdep" ];
assert missing [ "newdep; python_version == '3.12'" ] [ ] == [ "newdep" ];
assert missing [ "newdep; python_full_version > \"3.12.1\"" ] [ ] == [ "newdep" ];
assert missing [ "newdep; python_version < '3.9' or sys_platform == 'linux'" ] [ ] == [ "newdep" ];
assert
  missing
    [ "newdep; sys_platform == 'win32' or os_name == 'posix' and platform_machine == 'x86_64'" ]
    [ ] == [ "newdep" ];
assert
  missingIn (linux // { sys_platform = "darwin"; }) [ "newdep; sys_platform == 'darwin'" ] [ ]
  == [ "newdep" ];
assert missing [ "newdep; sys_platform == 'darwin'" ] [ ] == [ ];
# Extras and version constraints do not matter, and a name is added once.
assert missing [ "newdep[extra]>=1,<2" ] [ ] == [ "newdep" ];
assert missing [ "newdep>=1" "NewDep; sys_platform == 'linux'" "newdep" ] [ ] == [ "newdep" ];
assert
  missing [ "newdep" "backports.zstd" ] [ ] == [
    "newdep"
    "backports-zstd"
  ];
# A package the set does not have is left to the runtime dependency check,
# and its marker is not read.
assert missing [ "notpackaged>=1" ] [ ] == [ ];
assert missing [ "notpackaged; (a form nobody reads)" ] [ ] == [ ];
# A marker this file cannot read, on a package that would be added, stops
# evaluation rather than guess.
assert reject (missing [ "newdep; (python_version >= '3.12')" ] [ ]);
assert reject (missing [ "newdep; sys_platform in 'linux darwin'" ] [ ]);
assert reject (missing [ "newdep; extra == 'docs'" ] [ ]);
assert reject (missing [ "newdep; sys_platform >= 'linux'" ] [ ]);
assert reject (missing [ "newdep; '3.12' <= python_version" ] [ ]);
true
