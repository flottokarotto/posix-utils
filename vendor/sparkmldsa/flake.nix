{
  description = "Reproducible SPARKMLDSA build, proof, KAT, residue, and timing environment";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  };

  outputs =
    { nixpkgs, ... }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
      ];
      forAllSystems = nixpkgs.lib.genAttrs systems;
    in
    {
      devShells = forAllSystems (
        system:
        let
          pkgs = import nixpkgs { inherit system; };
          alirePackages =
            if system == "x86_64-linux" then
              [ pkgs.alire ]
            else
              [ ];
        in
        {
          default = pkgs.mkShell {
            packages = alirePackages ++ (with pkgs; [
              bash
              coreutils
              curl
              findutils
              gawk
              gcc
              git
              gnugrep
              gnused
              openssl
              patchelf
              procps
              python3
              valgrind
              valgrind.dev
              which
            ]);

            buildInputs = with pkgs; [ valgrind ];

            shellHook = ''
              export C_INCLUDE_PATH="${pkgs.valgrind.dev}/include''${C_INCLUDE_PATH:+:$C_INCLUDE_PATH}"
              echo "SPARKMLDSA dev shell: use ci/check.sh or ci/timing.sh all."
            '';
          };
        }
      );
    };
}
