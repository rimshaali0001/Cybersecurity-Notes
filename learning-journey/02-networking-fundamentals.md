# Day 1 — Networking fundamentals

**AI-assisted study starter; personally verify each example.**

| Concept | Purpose |
|---|---|
| IP address | Identifies a network interface for routing traffic |
| DNS | Resolves names to records such as IPv4/IPv6 addresses |
| TCP | Reliable, ordered byte stream |
| UDP | Datagram transport without built-in delivery guarantees |
| Port | Identifies a transport-layer service endpoint |
| Gateway | Next hop used to reach other networks |

Common ports: SSH 22/TCP, DNS 53/UDP or TCP, HTTP 80/TCP, HTTPS 443/TCP (HTTP/3 uses UDP), DHCP 67/68 UDP. Ports are conventional, not proof of service identity.

## Local defensive practice
- [ ] Inspect local interfaces with `ip addr` and routes with `ip route`.
- [ ] Inspect listening services with `ss -tuln`.
- [ ] Compare loopback versus all-interface listeners; explain why binding matters.
- [ ] Write a sanitized summary: do not publish real addresses, usernames, hostnames or internal network details.

## Cloud connection
Network segmentation and security-group rules limit exposure. Understand source, destination, protocol and port before granting access.

## My observation
_Not recorded yet._
