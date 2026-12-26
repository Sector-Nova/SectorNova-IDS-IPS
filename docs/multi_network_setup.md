# Multi-network Academy access

Use these steps only on systems and networks that you own or are authorized to test. SectorNova binds TCP/8000 on IPv4 `0.0.0.0` and IPv6 `::` when supported. Access logging runs outside CORS and authentication, records the socket peer separately from the resolved client IP, and trusts forwarding headers only when the socket peer matches `TRUSTED_PROXIES`.

The Access Monitor classifies a client in an interface subnet as **Same network** (or as Host-Only, VPN, Docker, or Bridged when the adapter identifies that mode). A client outside every host subnet is **Different network (routed)**. Recognized NAT gateway addresses remain visible and carry the warning **Real device IP hidden by NAT. Use Bridged/Host-Only or a routed network.**

## 1. Route between subnets or VLANs

The other subnet needs a route to the server's subnet, and the server side needs a return route. Configure the route on the router that connects the networks or enable IP forwarding on an authorized routing host.

For example, if the server network is `192.168.1.0/24` and the next-hop router on the client network is `10.20.0.1`, run on a Linux router:

```sh
sudo ip route add 192.168.1.0/24 via 10.20.0.1
```

On Windows, an elevated command prompt can use:

```bat
route -p add 192.168.1.0 mask 255.255.255.0 10.20.0.1
```

Replace those example networks with the routes in your topology. Permit TCP/8000 through each router and the host firewall. Test the exact server interface address shown by `python scripts/check_network.py`.

## 2. Add a second adapter to the server or VM

Add a second Bridged, Host-Only, or Internal adapter to the host/VM. Give it an address on the client network and confirm the interface is up. Restart SectorNova so interface inventory is refreshed. The startup banner and Admin > Access Monitor > **Reachability Diagnostics** show a URL for each active interface. Use the URL on the adapter connected to the client network.

Host-Only and Internal networks are isolated unless the server has an adapter on that same network. A second adapter provides reachability; it does not create routing between unrelated networks by itself.

## 3. VirtualBox or VMware NAT

Add a port-forward rule on the VM's NAT adapter:

```text
Protocol: TCP
Host address: 0.0.0.0 (or the host-side address you intend to expose)
Host port: 8000
Guest address: the VM's NAT address
Guest port: 8000
```

Restrict the host address and firewall source CIDR when possible. The VM normally sees the NAT gateway as the socket peer, so Access Monitor records that gateway and marks it as NAT; it cannot recover the hidden endpoint address. Use Bridged, Host-Only, or a routed network when the endpoint's real IP is required.

## 4. WireGuard VPN

Install `wireguard-tools` and provide an endpoint reachable by authorized peers. The helper generates a server key, a single peer key, `/etc/wireguard/wg0.conf`, and a client configuration with mode `0600`; it refuses to overwrite an existing setup:

```sh
sudo sh scripts/setup_wireguard.sh --endpoint vpn.example.net:51820
```

Use your actual public DNS name/IP and port. The script starts `wg0` but does not change firewall/router rules. Permit inbound UDP on the chosen WireGuard port only from authorized VPN peers and forward that port if the server is behind a router. Transfer `/root/sectornova-wireguard-client.conf` to the authorized peer over a secure channel and protect the file as a private key. The default tunnel is `10.77.0.0/24`; choose non-overlapping values with `--server-address`, `--client-address`, and `--client-allowed-ips` if your topology already uses that range.

The remote peer should use the server tunnel address for Academy access, for example `http://10.77.0.1:8000/`. SectorNova identifies interfaces whose names contain `tun`, `tap`, `wg`, `ppp`, or `vpn` as VPN interfaces.

## 5. Reverse proxy and trusted forwarding

Set `TRUSTED_PROXIES` to the proxy socket address or its narrow CIDR, for example:

```dotenv
TRUSTED_PROXIES=10.20.0.10/32
DEBUG_WHOAMI=true
```

Configure the proxy to overwrite the forwarded client address instead of passing through a client-supplied value. For Nginx:

```nginx
proxy_set_header X-Forwarded-For $remote_addr;
proxy_set_header X-Real-IP $remote_addr;
proxy_set_header Host $host;
```

Restart the backend after changing `.env`. Do not trust an entire LAN or public range unless every host in that range is an authorized proxy. The Uvicorn launcher disables automatic proxy-header processing; SectorNova applies its own CIDR-checked resolution.

When enabled, verify from the remote client:

```sh
curl -v http://<server-interface-ip>:8000/api/whoami-debug
```

The public diagnostic returns `404` unless `DEBUG_WHOAMI=true`. Admins can use `/api/admin/access/debug/whoami` without enabling the public endpoint. Disable `DEBUG_WHOAMI` after troubleshooting if public diagnostics are not needed.

## 6. Docker networking

On Linux, the supplied Compose service uses:

```yaml
network_mode: host
```

This preserves the host's network stack and socket peer address. Docker Desktop may not provide equivalent host networking on every platform; bridged Docker can replace the source address with a `172.x` gateway. In that case the event stays visible as Docker/NAT and carries the hidden-source warning. Prefer host networking where supported or use a routed/bridged VM interface when the original IP is required.

## Firewall and verification

The firewall scripts open TCP/8000 on all Windows firewall profiles or through UFW. Their default source is `any`; narrow access to a network you control when possible:

```sh
sh scripts/open_firewall.sh --allow-from 10.20.0.0/24
```

```bat
scripts\open_firewall.bat --allow-from 10.20.0.0/24
```

Run `python scripts/check_network.py` on the server to inspect host interfaces, URL candidates, listener state, and remote `ping`/`curl` commands. Run the displayed commands from the other authorized device. In Admin > Access Monitor, click **Test from another network** and confirm the connection appears with the expected interface and network badge.

`psutil` TCP connection visibility may require elevated OS permissions. Scapy packet capture and kernel drop logs also require platform capture/log privileges. The kernel-drop helper only records rules that the host firewall actually logs with the `SECTORNOVA-DROP` prefix; it does not replace firewall policy or guarantee visibility into unlogged drops. The built-in prevention list remains an app-level 403 blocklist; automatic host firewall modification is not enabled.

## 7. Phone hotspot and CGNAT

When the laptop uses a phone hotspot, its private DHCP address is reachable only from clients routed by that hotspot. Mobile carriers commonly put the hotspot behind carrier-grade NAT, so a connection from another Wi-Fi network or mobile carrier cannot route to the laptop. Port forwarding on the phone does not create an inbound route through the carrier's CGNAT. Use Cloudflare Tunnel, ngrok, Tailscale, or a VPN endpoint on a reachable VPS instead.

Hotspot addresses may change after disconnect/reconnect. SectorNova refreshes the host interface list in Settings, and the next server start prints the current interface URLs. Cloudflare named tunnels and Tailscale MagicDNS provide stable names independent of the hotspot address.

To check hotspot client isolation, connect a second device to the same hotspot, find the laptop's hotspot IP, and try a ping followed by `http://<laptop-hotspot-ip>:8000/`. Android clients can use an approved terminal utility or network diagnostic app; on Windows use `ping <laptop-hotspot-ip>`. Phones may block ICMP, so also try the HTTP URL. If neither works, inspect the phone's AP/client isolation setting and its connected-device list. A tunnel is not required for clients that can already reach the local hotspot subnet.

## 8. Cloudflare Tunnel

Install the official `cloudflared` client on the laptop. For a temporary quick tunnel, set these values in `.env` and restart SectorNova:

```dotenv
TUNNEL_MODE=cloudflare
TRUSTED_PROXIES=127.0.0.1/32,::1/128
CLIENT_IP_HEADER=CF-Connecting-IP,X-Forwarded-For
```

Run `scripts\start_tunnel_cloudflare.bat` on Windows or `sh scripts/start_tunnel_cloudflare.sh` on Linux/macOS. The tunnel process prints the generated `https://....trycloudflare.com` URL; Admin > Settings also displays the URL and QR code. Quick URLs are temporary and can change on restart. The server trusts Cloudflare headers only when the direct socket peer is in `TRUSTED_PROXIES`; Uvicorn proxy-header processing remains disabled.

The Cloudflare/ngrok client address is the source address visible to the tunnel provider. On mobile data this is often the carrier's public CGNAT egress address, not the phone's private hotspot/LAN address. A public HTTP tunnel cannot reveal a handset address hidden by carrier NAT. Tailscale instead records the connected peer's tailnet IP.

For a stable hostname, create and DNS-route a named tunnel using the Cloudflare dashboard/CLI. Configure its ingress to forward the hostname to `http://127.0.0.1:8000`, then set the tunnel name and URL:

```dotenv
TUNNEL_MODE=cloudflare
TRUSTED_PROXIES=127.0.0.1/32,::1/128
CLOUDFLARE_TUNNEL_NAME=sectornova
PUBLIC_ACCESS_URL=https://academy.example.com
```

Restart SectorNova and start the tunnel from Admin > Settings or run `scripts\start_tunnel_cloudflare.bat` / `sh scripts/start_tunnel_cloudflare.sh`; the manager uses the configured named tunnel and reports its stable URL. The tunnel's DNS record and ingress must already exist. Quick tunnels are not persistent hostnames; use a named tunnel for a stable domain.

## 9. Tailscale and ngrok

For a private lab overlay, install Tailscale on the laptop and authorized clients, sign them into the same tailnet, then run `scripts\setup_tailscale.bat` or `sh scripts/setup_tailscale.sh`. Set `TUNNEL_MODE=tailscale`, restart SectorNova, and open the Academy at `http://<tailscale-100.x-address>:8000/` (or the displayed MagicDNS name). Tailscale traffic is direct to the host, so the socket peer is the client's actual tailnet IP; no forwarded header is used. Admin access allows the Tailscale range when the host detects a `tailscale` interface.

For an alternative public HTTP URL, install ngrok, configure its account token locally, set `TUNNEL_MODE=ngrok` and `TRUSTED_PROXIES=127.0.0.1/32,::1/128`, then run `scripts\start_tunnel_ngrok.bat` or `sh scripts/start_tunnel_ngrok.sh`. SectorNova reads the local ngrok tunnel API and displays the generated HTTPS URL. The client address is taken from `X-Forwarded-For` only for a trusted loopback peer.

Cloudflare/ngrok are HTTP(S) tunnels and do not provide raw IP connectivity. Use Tailscale or a routed VPN/LAN for network-level diagnostics. Keep the public tunnel warning in Settings visible to users, allowlist only the specific remote administrator source CIDRs in `ADMIN_ALLOWED_CIDRS`, and stop public access when it is not needed.

## 10. WireGuard through a reachable VPS or router forwarding

If the laptop is behind hotspot CGNAT, a low-cost VPS with a public address can be the WireGuard hub: the laptop initiates an outbound persistent tunnel to the VPS, authorized remote devices connect to that same hub, and the VPS routes only the required VPN subnet to the laptop. Enable IP forwarding and narrowly scoped firewall rules on the VPS, assign non-overlapping tunnel addresses, and ensure the laptop's route back to peers uses the tunnel. This is a separate hub-and-spoke setup; the local `setup_wireguard.sh` helper creates a WireGuard endpoint on the machine where it runs and does not provision a VPS or carrier route.

Router port forwarding works only when the router has a publicly reachable WAN address and its provider permits inbound traffic. Forwarding TCP/8000 does **not** work on a mobile hotspot behind carrier-grade NAT. Prefer a tunnel or VPS-based VPN there. When a router or VM NAT gateway is the only visible source, Access Monitor reports that gateway and the NAT warning rather than inventing a client address.

## 11. Admin security, TOTP, and offline GeoIP

Admin paths (`/admin`, `/api/admin/*`, and the access WebSocket) are hidden with HTTP 404 from source IPs outside the allowlist. Loopback and private host-interface subnets are allowed; Tailscale peers are allowed when the interface is present. Add specific extra CIDRs with `ADMIN_ALLOWED_CIDRS`, for example `ADMIN_ALLOWED_CIDRS=198.51.100.24/32`. If the public tunnel is used for Academy only, do not add a broad public CIDR. Admin login requires a 12–72 byte password with at least three character classes and locks out after five failed attempts for 15 minutes.

Optional TOTP uses a Base32 secret configured as `ADMIN_TOTP_SECRET` in `.env`; generate it locally and add it to an authenticator app without sharing it. For example, with Python:

```sh
python -c "import base64,secrets; print(base64.b32encode(secrets.token_bytes(20)).decode())"
```

To show country codes for public visitors, obtain a licensed offline GeoIP Country MMDB from its publisher, keep it local, and set `GEOIP_DB_PATH` to its path. No IP geolocation service is contacted by SectorNova; without a local database, country is blank.

## 12. Safe remote verification

From the second network, open the active tunnel URL and request `/api/health`. When `DEBUG_WHOAMI=true`, request `/api/whoami-debug` to inspect the peer, resolved client address, and tunnel path; turn it off when no longer needed. Confirm Access Monitor shows the expected client IPv4 and Via badge (Cloudflare, ngrok, Tailscale, or Direct LAN), and test Admin route hiding from a non-allowlisted address without attempting credential guessing or disruptive scanning. The Admin **Test URL** control checks the tunnel's public health endpoint from the server.
