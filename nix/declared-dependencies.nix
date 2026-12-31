# The dependencies a component's pyproject.toml declares that its recipe does
# not list by hand.
#
# Each recipe in python.nix lists its dependencies, because several need a
# pinned, patched or renamed package. A dependency upstream adds later was in
# no list, so every tree from that commit on failed its runtime dependency
# check until somebody edited the list: cle's backports.zstd on 2026-12-31
# (pull request 910 of angr/cle). A new requirement the package set already has
# under its own name is now taken from the tree. A tree whose requirements are
# all listed gets nothing added, so its derivation is what it was.
#
# Version constraints are left to the runtime dependency check, which reads
# them from the built wheel. A package the set does not have is left to it
# too, and fails there by name.
lib:
let
  normalize = name: lib.toLower (builtins.replaceStrings [ "_" "." ] [ "-" "-" ] name);

  # One comparison of an environment marker, `variable operator 'value'`.
  comparison =
    environment: spec: text:
    let
      parts = builtins.match "[[:space:]]*([a-z_]+)[[:space:]]*(==|!=|<=|>=|<|>)[[:space:]]*['\"]([^'\"]*)['\"][[:space:]]*" text;
      variable = builtins.elemAt parts 0;
      operator = builtins.elemAt parts 1;
      value = builtins.elemAt parts 2;
      actual =
        environment.${variable}
          or (throw "`${spec}`: nix/declared-dependencies.nix has no value for the marker variable ${variable}; teach it");
      order = builtins.compareVersions actual value;
      isVersion = variable == "python_version" || variable == "python_full_version";
    in
    if parts == null then
      throw "`${spec}`: nix/declared-dependencies.nix does not read the marker `${text}`; teach it this form"
    else if operator == "==" then
      (if isVersion then order == 0 else actual == value)
    else if operator == "!=" then
      (if isVersion then order != 0 else actual != value)
    else if !isVersion then
      throw "`${spec}`: the marker `${text}` orders ${variable}, which is not a version; teach nix/declared-dependencies.nix what it means"
    else if operator == "<" then
      order < 0
    else if operator == "<=" then
      order <= 0
    else if operator == ">" then
      order > 0
    else
      order >= 0;
in
rec {
  # The marker values of the interpreter and platform the package set builds
  # for (PEP 508).
  environmentFor =
    { stdenv, python }:
    let
      host = stdenv.hostPlatform;
    in
    {
      sys_platform = if host.isDarwin then "darwin" else "linux";
      platform_system = if host.isDarwin then "Darwin" else "Linux";
      os_name = "posix";
      platform_machine = if host.isDarwin && host.isAarch64 then "arm64" else host.uname.processor;
      implementation_name = "cpython";
      platform_python_implementation = "CPython";
      python_version = python.pythonVersion;
      python_full_version = python.version;
    };

  # Whether a marker holds: comparisons joined by `and` and `or`, `and` binding
  # tighter, as PEP 508 has it. Parentheses, `in` and `not in` stop evaluation
  # with a message that names the requirement.
  holds =
    environment: spec: marker:
    builtins.any (
      alternative: builtins.all (comparison environment spec) (lib.splitString " and " alternative)
    ) (lib.splitString " or " marker);

  # A requirement's normalized name and its marker (null when it has none).
  parse =
    spec:
    let
      parts = builtins.match "[[:space:]]*([A-Za-z0-9][A-Za-z0-9._-]*)([^;]*)(;(.*))?" spec;
    in
    if parts == null then
      throw "invalid requirement `${spec}`"
    else
      {
        inherit spec;
        name = normalize (builtins.elemAt parts 0);
        marker = builtins.elemAt parts 3;
      };

  # The names among `requirements` that apply here, that `handled` does not
  # cover and that `available` says the package set has. A marker is read only
  # for such a name, so a form this file cannot read on a listed dependency
  # stops nothing.
  missing =
    {
      requirements,
      handled,
      available,
      environment,
    }:
    let
      covered = map normalize handled;
      wanted =
        requirement:
        !(builtins.elem requirement.name covered)
        && available requirement.name
        && (requirement.marker == null || holds environment requirement.spec requirement.marker);
    in
    lib.unique (map (requirement: requirement.name) (builtins.filter wanted (map parse requirements)));

  # The packages to add to `listed` for the tree `source`. `ignored` names
  # requirements the recipe drops or supplies another way.
  extra =
    {
      source,
      packages,
      listed,
      ignored ? [ ],
      environment,
    }:
    let
      project = builtins.fromTOML (builtins.readFile (source + "/pyproject.toml"));
    in
    map (name: packages.${name}) (missing {
      requirements = project.project.dependencies or [ ];
      handled = map (package: package.pname or (lib.getName package)) listed ++ ignored;
      available = name: packages ? ${name};
      inherit environment;
    });
}
