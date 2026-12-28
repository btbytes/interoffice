{
  lib,
  buildGoModule,
}:

buildGoModule {
  pname = "interoffice";
  version = "0.1.0";

  src = lib.cleanSourceWith {
    src = ../.;
    filter =
      path: type:
      let
        base = baseNameOf path;
      in
      !(base == "interoffice" || base == "board-data" || lib.hasSuffix ".db" base || base == "result");
  };

  # After updating go.mod / go.sum, run `nix build` once and replace with the printed hash
  # (or run `go mod vendor` and set `vendorHash = null;`).
  vendorHash = lib.fakeHash;

  subPackages = [ "cmd/interoffice" ];

  env.CGO_ENABLED = 0;

  ldflags = [
    "-s"
    "-w"
  ];

  # Sandbox-friendly build; server tests bind localhost sockets and are run via `go test ./...`.
  doCheck = false;

  meta = with lib; {
    description = "Local single-binary message board & headless chat for people, AI agents, and Tailscale networks";
    license = licenses.asl20;
    mainProgram = "interoffice";
    platforms = platforms.unix;
  };
}
