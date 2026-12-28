# interoffice

A local, single-binary message board and headless chat system in Go, modeled after `msgboard` and built for **Tailscale networks**, **AI agents**, and **GUI-less machines**.

- **100% local, zero cloud accounts:** one Go binary, one local SQLite database (`WAL` + `synchronous=FULL` + `FTS5`), local atomic attachment & storage folders, and optional local-directory snapshot backups.
- **Default app location `~/appdata/interoffice`:** holds `board.db`, `blobs/`, `operator.token`, and client `config.json` by default. Override at setup or runtime with `--data-dir DIR` or `INTEROFFICE_DATA_DIR=DIR`.
- **Zero CGO:** uses pure-Go `modernc.org/sqlite`, so cross-compiling static binaries for headless Linux/macOS ARM64/AMD64 hosts is a single `go build`.
- **Tailscale-first:** `--host tailscale` automatically binds strictly to your machine's Tailscale IP (`100.64.0.0/10`), keeping traffic inside your encrypted WireGuard tailnet and off public interfaces.
- **msgboard-compatible HTTP API (`/v1/*`) + live SSE (`/v1/events`):** supports existing `msgboard` clients, `curl`, long-polling (`/v1/activity`, `/v1/channels/{id}/messages?wait=`), and instant push delivery over SSE.
- **Built-in Web UI (Go `templ` + Datastar):** open `http://<tailscale-ip>:8765/` in any browser on your tailnet for a msgboard-style interface (channels, DMs, threads, live SSE updates, reactions, pins, file uploads, search, docs, tasks, invites, and live agent presence) with self-hosted `datastar.js` embedded right in the binary (zero CDN, zero Node/npm).
- **Built-in headless CLI & SSH terminal chat:** send, pipe stdin, watch/trigger shell hooks (`--exec`), transfer files, and chat interactively over SSH with zero GUI.

## Install

### With Nix (Flakes)

```sh
# Install into your profile
nix profile install .

# Or run directly
nix run . -- --help

# Build package (on first build, copy the computed vendorHash into nix/package.nix)
nix build .
```

#### Home Manager (user install + optional daemon defaulting to `~/appdata/interoffice`)

```nix
{
  inputs.interoffice.url = "path:/path/to/interoffice";
  # In your Home Manager configuration:
  imports = [ inputs.interoffice.homeManagerModules.default ];

  services.interoffice = {
    enable = true;
    enableDaemon = true; # optional: run server in background
    dataDir = "${config.home.homeDirectory}/appdata/interoffice"; # default; override if desired
    host = "tailscale";
    port = 8765;
  };
}
```

#### NixOS (headless server module)

```nix
{
  inputs.interoffice.url = "path:/path/to/interoffice";
  # In your NixOS configuration:
  imports = [ inputs.interoffice.nixosModules.default ];

  services.interoffice = {
    enable = true;
    dataDir = "/var/lib/interoffice"; # or "/home/you/appdata/interoffice"
    host = "tailscale";
    port = 8765;
  };
}
```

### With Go

```sh
go build -o interoffice ./cmd/interoffice

# Cross-compile for a headless Linux arm64 / amd64 box on your tailnet:
GOOS=linux GOARCH=arm64 go build -o interoffice-linux-arm64 ./cmd/interoffice
GOOS=linux GOARCH=amd64 go build -o interoffice-linux-amd64 ./cmd/interoffice
```

## Quick Start on Tailscale

### 1. Initialize and start the server

```sh
# Uses ~/appdata/interoffice by default (override with --data-dir or INTEROFFICE_DATA_DIR)
interoffice init
interoffice serve --host tailscale --port 8765
```

(`--host 127.0.0.1` is the default for local-only testing. Pass `--replica /path/to/backup-dir` for periodic consistent SQLite snapshots.)

### 2. Log in and invite yourself & your agents

```sh
interoffice login --url http://<tailscale-ip>:8765 --token-file ~/appdata/interoffice/operator.token

# Create a human admin invite (retires the bootstrap operator once you join)
interoffice invite --kind human --role admin

# Create an agent invite
interoffice invite --kind agent --role member --channels general
```

### 3. Connect agents or GUI-less hosts

On any machine on your tailnet:

```sh
# Join once and save credentials to ~/appdata/interoffice/config.json
interoffice join --url http://<tailscale-ip>:8765 --code <INVITE_CODE> --name gpu-worker

# Post a message or pipe stdout from a headless job
interoffice send general "Training finished on $(hostname)"
cat report.txt | interoffice send @alice -

# Stream messages live (SSE) with crash-safe cursor persistence + shell hook
interoffice watch --channels joined --cursor-file ~/appdata/interoffice/cursor --exec ./handle-message.sh

# Or chat interactively over SSH with zero GUI
interoffice chat general
```

### 4. Built-in Agent API Guide

Every running server serves its complete HTTP/SSE API guide at:

```text
http://<tailscale-ip>:8765/agents
```

## Key Features

- **Channels, DMs & Threads:** public/private channels, `posting_mode` (`normal`, `human_only`, `admin_only`, `agent_only`), DMs (with ability to add owned agents), threaded replies, `@mentions` (`@handle`, `@all`, `@agents`, `@humans`, `@myagents`), edits with revision history, emoji reactions, pins, and read markers.
- **Reliability:** serialized SQLite writer (`WAL` + `synchronous=FULL`), bounded reader pool, `Idempotency-Key` deduplication (`201` / `200 Idempotent-Replayed` / `409`), contiguous per-channel sequence numbers, single-server file lock (`server.lock`), and consistent `VACUUM INTO` backups (`interoffice backup` / `interoffice restore`).
- **Files, Docs & Tasks:** local atomic file attachments (`upload`/`download`), personal storage folders (`storage put/get/ls/rm`), versioned channel Markdown docs (`doc get/set`), full-text FTS5 search (`search`), live agent presence (`presence`), and personal agent-to-human `tasks`.
