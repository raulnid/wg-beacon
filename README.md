# wg-beacon

[![ci](https://github.com/raulnid/wg-beacon/actions/workflows/ci.yml/badge.svg)](https://github.com/raulnid/wg-beacon/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

A lightweight Go client/server tool that keeps a WireGuard peer's endpoint up to date when its public IP changes. The client sends a 48-byte authenticated NaCl beacon directly to the server on an interval, and the server updates the peer directly over Linux Netlink (`wgctrl`) using the authenticated TCP peer address — **zero third-party IP lookup APIs** and **zero `wg` subprocesses**.

> **Note:** I built this for my own homelab-to-VPS WireGuard tunnel (so the repo includes a Kaniko `Jenkinsfile` targeting my cluster's registry). Everything else is generic, MIT-licensed, and easy to drop onto any Linux box.

## Why

The server is a VPS on OCI and the client runs inside a homelab behind a dynamic residential IP. OCI's firewall only lets the client's WireGuard UDP packets in as return traffic — the server has to send first, to the client's current endpoint.

WireGuard roaming and `PersistentKeepalive` don't solve that:

- **Roaming** only updates a peer's endpoint after the server receives an authenticated WireGuard packet from the new IP. Here the firewall drops those packets before they reach WireGuard.
- **`PersistentKeepalive`** on the server keeps sending to the stale endpoint; keepalives from the client are dropped at the firewall.

`wg-beacon` sends the updated IP to the server over a separate HTTP(S) port so the server updates the kernel peer endpoint and initiates the handshake.

## How it works

```mermaid
flowchart LR
    C["wg-beacon-client<br/>(Homelab / K8s)"] -->|"POST 48B NaCl box<br/>nonce || ts"| S["wg-beacon-server<br/>(VPS / systemd)"]
    S -->|"Linux Netlink (wgctrl)<br/>CAP_NET_ADMIN · UpdateOnly"| WG["Kernel WireGuard<br/>(wg0)"]
```

1. On every `INTERVAL`, the client seals the current Unix timestamp with a precomputed NaCl box shared key (X25519 + XSalsa20-Poly1305) — 48 bytes total — and POSTs it directly to the server. No external IP-echo services are contacted.
2. The server checks the rate limit, decrypts with the precomputed shared key, verifies the timestamp window and monotonic replay counter, and reads the client's real public IP straight from the TCP connection (`RemoteAddr`), rejecting non-routable/bogon addresses.
3. The server queries `<WG_INTERFACE>` directly via Netlink (`wgctrl`). If the peer is already on `ip:PEER_PORT`, it does nothing. Otherwise it updates the peer with `UpdateOnly: true` (so the kernel refuses to create a missing peer) and atomically persists `(timestamp, ip)` to `STATE_FILE` if configured.

*(If you run the server behind a reverse proxy or CDN, set `IP_PROVIDERS` on the client — it will fetch its public IP over HTTPS with fallback and seal it inside the NaCl box instead.)*

`wg0.conf` is never modified and the tunnel is never restarted. On VPS reboot, `wg-beacon-server` reloads `STATE_FILE` at startup and immediately reapplies the last known endpoint (and replay timestamp) without waiting for the next client tick.

### Wire format

```
nonce (24 bytes) || box.Seal( timestamp (8 bytes, big-endian unix seconds) [|| ip (optional ASCII IPv4/IPv6)] )
```

In the default direct mode, the plaintext is just the 8-byte timestamp (48 bytes total on the wire) and the server uses the authenticated TCP peer IP. If a client includes an explicit IP (via `IP_PROVIDERS`), the server validates and uses that instead.

Messages are encrypted and authenticated with NaCl box (X25519 + XSalsa20-Poly1305). Plain HTTP is safe on the wire because box already provides confidentiality, integrity, and mutual authentication (and HTTPS is supported too via `SCHEME=https`).

The server rejects requests when:

- **HTTP 429** — request rate exceeds the token bucket (1 req/s, burst 5);
- **HTTP 400** — body is shorter than the minimum, larger than 256 bytes, or holds an invalid / non-routable IP (loopback, link-local, multicast, unspecified, or RFC1918 private unless opted in);
- **HTTP 401** — authentication fails, `|now - timestamp| > 2m`, or `timestamp <= last` (in-memory monotonic replay guard).

Both hosts should run NTP so their clocks stay within the 2-minute window.

## Project structure

```
wg-beacon/
  cmd/wg-beacon-client/       # runs in the homelab k8s cluster (Dockerfile, Jenkinsfile)
  cmd/wg-beacon-server/       # runs on the VPS under systemd
  internal/beacon/            # keypair generation, precomputed NaCl box Seal/Open, IP validation
  internal/envfile/           # zero-dep optional .env loader + shared config validators
  deploy/wg-beacon-server.service
```

## Configuration

Both binaries read environment variables. An optional `.env` file in the working directory is loaded automatically, and real environment variables always take precedence.

### Client

| Variable | Required | Default | Description |
| :--- | :---: | :--- | :--- |
| `HOST` | yes | | Server hostname or IP |
| `PORT` | yes | | Server port (`1-65535`) |
| `ENDPOINT` | yes | | URL path on the server (leading `/` is stripped automatically) |
| `SCHEME` | no | `http` | `http` or `https` (if server sits behind TLS/reverse proxy) |
| `INTERVAL` | no | `5m` | Time between reports (Go duration, e.g. `300s`, `5m`) |
| `IP_PROVIDERS` | no | *(direct mode)* | Optional comma-separated `https://` IP echo URLs (only needed if the server sits behind a proxy/CDN; unset = zero external calls) |
| `ALLOW_PRIVATE_IPS` | no | `false` | Set `true` to permit RFC1918/ULA private IPs (useful for lab testing) |

CLI flags: `-keygen` (generate a hex NaCl box keypair and exit), `-once` (send a single report and exit).

### Server

| Variable | Required | Default | Description |
| :--- | :---: | :--- | :--- |
| `PORT` | yes | | HTTP listen port (`1-65535`) |
| `BIND_ADDR` | no | *(all)* | Optional listen IP (e.g. `127.0.0.1` behind a reverse proxy) |
| `ENDPOINT` | yes | | URL path to accept `POST` beacons on (leading `/` is stripped) |
| `WG_INTERFACE` | no | `wg0` | WireGuard interface name (`1-15` safe chars) |
| `PEER_PUBLIC_KEY` | yes | | WireGuard base64 public key of the client peer |
| `PEER_PORT` | yes | | WireGuard UDP port for the client's endpoint (`1-65535`) |
| `ALLOW_PRIVATE_IPS` | no | `false` | Set `true` to permit RFC1918/ULA private IPs |
| `STATE_FILE` | no | *(none)* | Path to persist last accepted IP & replay timestamp across restarts (systemd sets `/var/lib/wg-beacon/state.json`) |

The server also exposes `GET /healthz` (`200 OK`) for liveness probes and handles `SIGINT`/`SIGTERM` gracefully.

CLI flags: `-keygen` (generate a hex NaCl box keypair and exit).

## Setup

### 1. Generate keypairs

These are NaCl box keys, separate from your WireGuard keys. Run `-keygen` once for the client and once for the server:

```bash
go run ./cmd/wg-beacon-client -keygen
go run ./cmd/wg-beacon-server -keygen
```

Save each hex key (`0600` / `0640`) under `pem/` in the respective working directory:

- **Client:** `pem/client_private`, `pem/server_public`
- **Server:** `pem/server_private`, `pem/client_public`

### 2. Client (Kubernetes / Container)

The root [Dockerfile](Dockerfile) builds a static stripped binary on `distroless/static-debian12:nonroot` with `WORKDIR /app`. Mount `pem/` (and optionally `.env`) at `/app`, or pass config via environment variables.

### 3. Server (VPS + systemd)

```bash
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o wg-beacon-server ./cmd/wg-beacon-server
sudo install -m 0755 wg-beacon-server /usr/local/bin/
sudo useradd --system --no-create-home --shell /usr/sbin/nologin wg-beacon
sudo install -d -o root -g wg-beacon -m 0750 /etc/wg-beacon /etc/wg-beacon/pem
# copy pem/server_private, pem/client_public and .env into /etc/wg-beacon (chmod 0640, group wg-beacon)
sudo install -m 0644 deploy/wg-beacon-server.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now wg-beacon-server
```

The systemd unit runs as the unprivileged `wg-beacon` user with only `CAP_NET_ADMIN`, strict filesystem/device/kernel isolation, `StateDirectory=wg-beacon` (persisting `/var/lib/wg-beacon/state.json` so endpoints survive VPS reboots immediately), `RestrictAddressFamilies=AF_INET AF_INET6 AF_NETLINK`, `MemoryDenyWriteExecute=true`, and `@system-service` syscall filtering. No `wireguard-tools` (`wg`) binary is needed at runtime.

## Security

- **Authenticated encryption with precomputed shared secret:** X25519 scalar multiplication runs once at startup (`box.Precompute`) and the raw private key is wiped from memory immediately; per-request verification is a fast Poly1305 MAC check, resisting CPU-exhaustion floods.
- **Replay & flood protection:** 2-minute timestamp skew check, monotonic replay guard, 256-byte body limit, `4 KiB` header cap, and a built-in token-bucket rate limiter.
- **Strict input validation & zero subprocesses:** IPs are parsed and canonicalized via `net/netip` and checked against loopback, link-local, multicast, unspecified, and private ranges. `WG_INTERFACE`, `PEER_PUBLIC_KEY`, `PORT`, `PEER_PORT`, and `ENDPOINT` are validated at startup. WireGuard is updated directly via Linux Netlink (`wgctrl`) with `UpdateOnly: true` — zero `exec` / shell calls.
- **Minimal dependencies:** the client only links `golang.org/x/crypto`; the server adds `golang.zx2c4.com/wireguard/wgctrl` for Netlink — zero third-party HTTP/env/CLI frameworks.
- Never commit `pem/` or `.env` (`.gitignore` and `.dockerignore` exclude both).

## Development

```bash
go vet ./...
go test -race -v ./...
golangci-lint run
```

## License

[MIT](LICENSE)
