{
  description = "NordLayer VPN for NixOS: the proprietary .deb daemon, run in an FHS chroot";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs = { self, nixpkgs }: {
    nixosModules.nordlayer = import ./nordlayer.nix;
    nixosModules.default = self.nixosModules.nordlayer;
  };
}
