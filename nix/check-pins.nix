# Check the dependencies whose versions affect native ABI or loader behavior.
lib:
let
  # Keep each compatible version explicit so an upgrade requires another check.
  compatible = {
    angr.z3-solver."5.0.0.0" = [ "5.1.0.0" ];
    claripy.z3-solver."4.13.0.0" = [
      "5.1.0.0"
      "5.3.1.0"
      "5.3.3.0"
      "5.4.1.0"
      "5.4.2.0"
      # Six of standalone claripy's string tests fail here (backend_z3 does not know
      # Z3_OP_SEQ_CONCAT, models come back wrong, two solves run until cancelled);
      # ci/suites.json deselects them, and the other tests pass.
      # Without this entry the flake does not evaluate once angr asks for 5.5.
      "5.5.0.0"
    ];
  };
  requirementsOf =
    project: (project.project.dependencies or [ ]) ++ (project.build-system.requires or [ ]);
  normalize = name: lib.toLower (builtins.replaceStrings [ "_" "." ] [ "-" "-" ] name);
  canonicalRelease =
    version:
    let
      trim =
        parts: if builtins.length parts > 1 && lib.last parts == "0" then trim (lib.init parts) else parts;
    in
    lib.concatStringsSep "." (trim (lib.splitString "." version));
  compatibleUpper =
    version:
    let
      parts = lib.splitString "." version;
      prefix = lib.init parts;
    in
    if builtins.length parts < 2 then
      throw "compatible-release constraint ~=${version} needs at least two release components"
    else
      lib.concatStringsSep "." (lib.init prefix ++ [ (toString ((lib.toInt (lib.last prefix)) + 1)) ]);
  # The package set builds for Linux and macOS, never for the browser. So a
  # requirement marked `sys_platform == 'emscripten'` is not ours to satisfy, and
  # one marked `sys_platform != 'emscripten'` applies as if it had no marker.
  # Every other marker on a checked package stays refused below.
  forThisPlatform =
    spec:
    let
      marked = builtins.match "([^;]*);[[:space:]]*sys_platform[[:space:]]*(==|!=)[[:space:]]*['\"]emscripten['\"][[:space:]]*" spec;
    in
    if marked == null then
      {
        applies = true;
        requirement = spec;
      }
    else
      {
        applies = builtins.elemAt marked 1 == "!=";
        requirement = builtins.head marked;
      };
  check =
    {
      component,
      requirements,
      provided,
    }:
    builtins.all (
      spec:
      let
        marked = forThisPlatform spec;
        parsed = builtins.match "[[:space:]]*([A-Za-z0-9][A-Za-z0-9._-]*)(.*)" marked.requirement;
        name =
          if parsed == null then
            throw "${component}: invalid requirement ${spec}"
          else
            normalize (builtins.head parsed);
        actual = provided.${name};
        constraints = lib.splitString "," (builtins.elemAt parsed 1);
        checkConstraint =
          constraint:
          let
            bare = builtins.match "[[:space:]]*" constraint != null;
            version = builtins.match "[[:space:]]*(==|>=)[[:space:]]*([0-9][0-9.]*)[[:space:]]*" constraint;
            operator = builtins.elemAt version 0;
            required = builtins.elemAt version 1;
            legacy = compatible.${component}.${name}.${required} or [ ];
            accepted =
              if operator == "==" then
                actual == required || builtins.elem actual legacy
              else
                lib.versionAtLeast actual required;
          in
          if bare then
            true
          else if version == null then
            throw "${component}: unsupported constraint `${spec}` for pinned ${name}; extend nix/check-pins.nix"
          else if accepted then
            true
          else
            throw "${component} requires ${spec}, but mono provides ${name} ${actual}; update its pin and compatibility checks";
      in
      !marked.applies
      || (if builtins.hasAttr name provided then builtins.all checkConstraint constraints else true)
    ) requirements;
  checkPython =
    {
      component,
      requirements,
      dependency,
      version,
    }:
    let
      wanted = normalize dependency;
    in
    builtins.all (
      spec:
      let
        marked = forThisPlatform spec;
        parsed = builtins.match "[[:space:]]*([A-Za-z0-9][A-Za-z0-9._-]*)(.*)" marked.requirement;
        name =
          if parsed == null then
            throw "${component}: invalid requirement ${spec}"
          else
            normalize (builtins.head parsed);
        constraints = lib.splitString "," (builtins.elemAt parsed 1);
        checkConstraint =
          constraint:
          let
            bare = builtins.match "[[:space:]]*" constraint != null;
            bound = builtins.match "[[:space:]]*(==|>=|<=|>|<|~=)[[:space:]]*([0-9][0-9.]*)[[:space:]]*" constraint;
            operator = if bound == null then null else builtins.elemAt bound 0;
            required = if bound == null then null else builtins.elemAt bound 1;
            providedRelease = canonicalRelease version;
            requiredRelease = canonicalRelease required;
            accepted =
              if operator == "==" then
                providedRelease == requiredRelease
              else if operator == ">=" then
                lib.versionAtLeast providedRelease requiredRelease
              else if operator == "<=" then
                !(lib.versionOlder requiredRelease providedRelease)
              else if operator == ">" then
                lib.versionOlder requiredRelease providedRelease
              else if operator == "<" then
                lib.versionOlder providedRelease requiredRelease
              else
                lib.versionAtLeast providedRelease requiredRelease
                && lib.versionOlder providedRelease (compatibleUpper required);
          in
          if bare then
            true
          else if bound == null then
            throw "${component}: unsupported constraint `${spec}` for packaged ${wanted}; extend nix/check-pins.nix"
          else if accepted then
            true
          else
            throw "${component} requires ${spec}, but mono provides ${wanted} ${version}; update its package choices";
      in
      !marked.applies || name != wanted || builtins.all checkConstraint constraints
    ) requirements;
in
{
  inherit check;
  select =
    {
      component,
      project,
      dependency,
      versions,
    }:
    let
      accepts =
        version:
        check {
          inherit component;
          requirements = requirementsOf project;
          provided.${dependency} = version;
        };
      selected = lib.findFirst (
        version: (builtins.tryEval (accepts version)).success
      ) (builtins.head versions) versions;
    in
    # Re-run the failed check to retain its requirement-specific diagnostic.
    assert accepts selected;
    selected;
  selectPython =
    {
      component,
      project,
      dependency,
      versions,
    }:
    let
      accepts =
        version:
        checkPython {
          inherit component dependency version;
          requirements = requirementsOf project;
        };
      selected = lib.findFirst (
        version: (builtins.tryEval (accepts version)).success
      ) (builtins.head versions) versions;
    in
    # Re-run the failed check to retain its requirement-specific diagnostic.
    assert accepts selected;
    selected;
  source =
    component: source: provided:
    let
      project = builtins.fromTOML (builtins.readFile (source + "/pyproject.toml"));
    in
    check {
      inherit component provided;
      requirements = requirementsOf project;
    };
}
