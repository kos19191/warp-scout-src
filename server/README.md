# WilyScout WireGuard egress gateway (prototype)

A self-hostable standard WireGuard UDP gateway for the WilyScout v2 cascade prototype. **No VLESS and no WilyScout-hosted relay are included.** The container does not add Amnezia-specific packet padding; it provides a standard WireGuard peer. This is a single-client development gateway, not a production multi-user service and not a public endpoint operated by the project.

The gateway provides an encrypted WireGuard link from a client to a Linux host and NATs that link to the host's Internet connection. In the planned WilyScout cascade, the link is the *outer transport*: WARP's encrypted UDP traffic will be routed through it, while the WARP tunnel remains the exit for app traffic. The current WilyScout release does not yet implement that upstream mode. Do not import this profile as the existing “second exit”: that is a different direction in the current app.

## Requirements

- A Linux host reachable from the phone by a public IPv4 address or DNS name.
- A UDP port reachable from the Internet (51820 by default), including any cloud firewall/security group and home-router port-forwarding.
- Docker Engine with the Compose v2 plugin.
- WireGuard kernel support on the host (`modprobe wireguard` where needed), plus permission for the container to create a WireGuard interface.
- The host needs outbound Internet access. Hosting and bandwidth are not provided by this repository and are not automatically free.

A home server can avoid a VPS rental if the ISP permits inbound UDP and the connection has a reachable public address. CGNAT commonly prevents inbound connections.

## Start the prototype

```sh
cd server
cp .env.example .env
# Edit .env: set WG_ENDPOINT to this host's public IP or DNS name.
docker compose up --build -d
```

Open `WG_PORT/udp` in the host firewall and provider firewall. The container stores its WireGuard keys and one client profile in `server/data/`; the directory is intentionally ignored by Git because it contains private keys.

The generated profile is:

```text
server/data/client.conf
```

It contains a private key and full-tunnel `AllowedIPs = 0.0.0.0/0`. Treat it as a secret, do not send it in chat or commit it, and revoke/rotate it if it leaks. The current container keeps that client key on the server volume as well; this is acceptable for a private prototype, but not the final multi-user provisioning design.

The key/profile template can be smoke-tested without Docker or a WireGuard kernel module:

```sh
./test-entrypoint.sh
```

## Important limits

- The current container creates **one** peer. It has no enrollment API, account system, billing, rate limits, multi-region failover, monitoring service, or automatic client provisioning. Do not expose a shared profile to multiple users.
- This is only the server-side first step. WilyScout still needs an in-process upstream data plane in its single Android `VpnService`; Android must not start a second VPN service. The outer socket to this gateway must be protected from VPN recursion; WARP transport must be carried inside the outer WireGuard path. The app-side packet path and fail-closed behavior are not implemented here yet.
- WARP still depends on Cloudflare endpoints. This gateway changes the source network from which WARP connects; it does not remove Cloudflare as a dependency or hide Android's active-VPN indicator from apps.
- The profile's MTU is for the outer WireGuard path. WilyScout's inner WARP MTU is configured separately; cascaded path MTU and TCP/UDP behavior must be measured before a beta is advertised as working.
- Until an end-to-end WilyScout client test succeeds through a real host, this is a development prototype, not a downloadable user feature.

## Next implementation steps

1. Add a separate upstream-profile setting in WilyScout; keep it distinct from Proton/second-exit settings.
2. Add an in-process outer WireGuard data plane and route WARP UDP transport through it. Never silently send WARP directly when strict cascade mode is selected.
3. Add packet-level tests for wrapping/routing and a gateway integration test; then test on an Android device with this container on a reachable host.
4. Replace the single generated profile with device-generated keys and an authenticated peer enrollment/revocation flow before considering any shared WilyScout-operated server.
