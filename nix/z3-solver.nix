# z3-solver, from upstream's platform wheels.
#
# angr's build and runtime Z3 pins must agree: rustylib links against libz3
# through z3-sys, while angr/_z3.py loads site-packages/z3/lib/libz3.so before
# importing the extension. Both must resolve to the same library.
#
# Linux wheels need autoPatchelfHook for their shared-library dependencies.
{
  lib,
  stdenv,
  fetchurl,
  autoPatchelfHook,
  python,
  angrSource,
}:

let
  wheels = {
    "5.1.0.0" = {
      x86_64-linux = {
        name = "z3_solver-${version}-py3-none-manylinux_2_27_x86_64.whl";
        path = "34/de/30329041d9a2dda11308576a80b5db17060e4b03a7ba7f550437fb38dd6b";
        hash = "sha256-362eMJ1wELH/a9sz8hVwoWA+9HJzcyIccRenREjwz+8=";
      };
      aarch64-linux = {
        name = "z3_solver-${version}-py3-none-manylinux_2_38_aarch64.whl";
        path = "ec/49/7db70c39fefde52eb5571ae709fa370260536439082d36b9ed1ab36bd1a0";
        hash = "sha256-Hc/My0sCeVHXrfJntbI256Z7hDPMNY2ALcsCgBUVh78=";
      };
      aarch64-darwin = {
        name = "z3_solver-${version}-py3-none-macosx_13_0_arm64.whl";
        path = "01/9a/cdb6db09d6aff6a803a94505aa24666db5e47df7aad0f2b1b0ddcb52ed12";
        hash = "sha256-OZo4qF14QQXl31oFwEpYFIG/24CvdCR3nPdvqEO05mw=";
      };
    };
    "5.3.1.0" = {
      x86_64-linux = {
        name = "z3_solver-${version}-py3-none-manylinux_2_27_x86_64.whl";
        path = "e9/ed/c327d486ef65228c367ef0f5c306abb3c805538c75db99600f68714ebb46";
        hash = "sha256-Pi4AvIDndoSdkX2qGU8zdZ/6YdZSioWc/Ekj7jJ3o4Y=";
      };
      aarch64-linux = {
        name = "z3_solver-${version}-py3-none-manylinux_2_38_aarch64.whl";
        path = "ca/dd/801aa58027558e8b9de4a2589c42ae6e4108e4db54ac8e373b77a8abe1db";
        hash = "sha256-vJQHLGEXlUpOy8gJln3wYuNzyyA+qpAdBSR7LAWP1Pc=";
      };
      aarch64-darwin = {
        name = "z3_solver-${version}-py3-none-macosx_13_0_arm64.whl";
        path = "c8/cd/4be9cece79a8021a84bd2ce544c24331d86269876fc44054c48816ce8b7c";
        hash = "sha256-48HlD3l3ECiz1um23FdR/aambA76zsM2Ta8Md9RMZAU=";
      };
    };
    "5.3.3.0" = {
      x86_64-linux = {
        name = "z3_solver-${version}-py3-none-manylinux_2_27_x86_64.whl";
        path = "2e/04/d785e50a2f6cd78549bebe730f2afeab5187c62085fc19b7ac272602fb2f";
        hash = "sha256-BDECOoInjatwbAKjIPYxeO4HVfuPEKXJgPC/48hPb5Y=";
      };
      aarch64-linux = {
        name = "z3_solver-${version}-py3-none-manylinux_2_38_aarch64.whl";
        path = "e9/e4/73b6722cb58aeac9b6e95e02d7837ad8d929e7ba613bc73c7216ef09bffa";
        hash = "sha256-cBYZ1JlWlYGeFQ6foQIYtnpaIkGGjzHd3M/i0/4V+YY=";
      };
      aarch64-darwin = {
        name = "z3_solver-${version}-py3-none-macosx_13_0_arm64.whl";
        path = "f6/c5/377b91ca159c84effd838f4e73181050c8dd02783a300b4cd245e44c365a";
        hash = "sha256-gU3etgdTXCEeEeGvYMnGn+j5V7MEADpWLZv8PO76KVw=";
      };
    };
    "5.4.1.0" = {
      x86_64-linux = {
        name = "z3_solver-${version}-py3-none-manylinux_2_27_x86_64.whl";
        path = "04/bd/0f7c575074092d7606751245a1e3577cf5ab922c2a59389f39c4f037c749";
        hash = "sha256-5oDOCDaDq8pdB8PlXC9iD/minLkcVI7u6ieuKegGBSI=";
      };
      aarch64-linux = {
        name = "z3_solver-${version}-py3-none-manylinux_2_38_aarch64.whl";
        path = "bc/74/b35af120d12a6a6d9f63bb607e0251b15f86f08843e6728c801973925055";
        hash = "sha256-8FbLlxS7fFatfSXYZ4a1pCyKPIDmixHzmvX0abU2Y5U=";
      };
      aarch64-darwin = {
        name = "z3_solver-${version}-py3-none-macosx_13_0_arm64.whl";
        path = "9f/08/914c3cc898098af6b2d4af02e6b332c71c495be21d0519f57d15b142ad01";
        hash = "sha256-lRikywP0mjjUsYlbgJEKEuCw0UQwBHK5VWJCZlc5bgE=";
      };
    };
    "5.4.2.0" = {
      x86_64-linux = {
        name = "z3_solver-${version}-py3-none-manylinux_2_27_x86_64.whl";
        path = "cd/7d/3fbe47f7422416afafb489ac2473f75c1acf9bcfc48376a446345255caeb";
        hash = "sha256-Z/c2dtmYk3jnN1puJyKaV9oX1to7+VDNeETHkiTBhac=";
      };
      aarch64-linux = {
        name = "z3_solver-${version}-py3-none-manylinux_2_38_aarch64.whl";
        path = "41/30/3164ca76a9e2d456d266044a13fb7041834102e1e45b6d87f195e4b64352";
        hash = "sha256-e8GG2KIciwrhkJ10p7QpChfxDl31KTMC1crdeqAN1/0=";
      };
      aarch64-darwin = {
        name = "z3_solver-${version}-py3-none-macosx_13_0_arm64.whl";
        path = "ab/17/5ee5ac7ab5e762b5ba8918ec58551dbe5b23fa633bd90ce6655ce5cb5f87";
        hash = "sha256-RuMs3p+FL/6h/giyPy5ehbNFpnMtdVvP3xzeAtP2h7Y=";
      };
    };
    "5.5.0.0" = {
      x86_64-linux = {
        name = "z3_solver-${version}-py3-none-manylinux_2_27_x86_64.whl";
        path = "7e/46/fae38234604627a175c91baa0a02bcb4c42786e33102a0f83cd3604e5965";
        hash = "sha256-/RSoczdIxOWm+KpFirWSdTQ2yX7gkAoXvP1vYYvH0GA=";
      };
      aarch64-linux = {
        name = "z3_solver-${version}-py3-none-manylinux_2_38_aarch64.whl";
        path = "d0/a2/e73af2bcc8d59f9b6b459e381fb3002d5df83342ceefc26ec24329cd8d90";
        hash = "sha256-xbjpEo3INaNBq2A1QehDmvLIZD7pCQD3fcN+jt1kQvQ=";
      };
      aarch64-darwin = {
        name = "z3_solver-${version}-py3-none-macosx_13_0_arm64.whl";
        path = "18/76/018e4426dde0cceb3b88bccd553aed4c5e8bf594e44d8cb37dfaebc39a79";
        hash = "sha256-6JHToOMfWJnTvu2DRbRWV4fLWdniuyBeyGp3ZnQJbok=";
      };
    };
  };
  version = (import ./check-pins.nix lib).select {
    component = "angr";
    project = builtins.fromTOML (builtins.readFile (angrSource + "/pyproject.toml"));
    dependency = "z3-solver";
    # Preserve the oldest compatible package for historical source trees.
    versions = lib.sort lib.versionOlder (builtins.attrNames wheels);
  };
  wheel =
    wheels.${version}.${stdenv.hostPlatform.system}
      or (throw "no z3-solver ${version} wheel for ${stdenv.hostPlatform.system}");
in
python.pkgs.buildPythonPackage {
  pname = "z3-solver";
  inherit version;
  format = "wheel";

  src = fetchurl {
    url = "https://files.pythonhosted.org/packages/${wheel.path}/${wheel.name}";
    inherit (wheel) hash;
  };

  nativeBuildInputs = lib.optionals stdenv.hostPlatform.isLinux [ autoPatchelfHook ];
  buildInputs = [ stdenv.cc.cc.lib ];

  pythonImportsCheck = [ "z3" ];

  # Where the extension's link step and angr/_z3.py both have to point.
  passthru.libraryDir = "${placeholder "out"}/${python.sitePackages}/z3/lib";

  meta = {
    description = "Python bindings and shared library for the Z3 theorem prover";
    homepage = "https://github.com/Z3Prover/z3";
    license = lib.licenses.mit;
  };
}
