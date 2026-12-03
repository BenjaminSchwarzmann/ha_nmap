# HomeRadar

HomeRadar discovers devices on your home network and scans TCP ports with Nmap. It publishes an aggregate sensor and optional per-host sensors to Home Assistant.

## Features

- Home Assistant OS app with host networking
- Automatic discovery of directly connected IPv4 LAN subnets
- Additional manually configured private IPv4 CIDRs
- Daily scan (default: 03:15) and optional scan on app start
- Nmap-powered network and TCP port discovery
- One-shot cleanup option to delete the sensor states created by HomeRadar
- Aggregate entity `sensor.netzwerk_ports`
- Optional per-host entities
- TCP connect scans; no privileged mode or raw-socket capability required
- Supports `amd64` and `aarch64`

## Installation

1. Open **Settings → Apps → App store → ⋮ → Repositories** in Home Assistant.
2. Add this repository URL:
   `https://github.com/BenjaminSchwarzmann/ha_nmap`
3. Find **HomeRadar**, install it, and open its configuration.
4. Create a Home Assistant long-lived access token in your Home Assistant profile and paste it into the app option `long_lived_token`.
5. Set `home_assistant_url` to your Home Assistant URL (for this network, `http://192.168.4.50:8123`).
6. Review `manual_targets`. The app automatically detects directly connected networks; manually add routed networks such as `192.168.1.0/24` through `192.168.10.0/24` as needed.
7. Start the app and check its log.

Never commit your Home Assistant token to GitHub.

## Network scope and safety

Only RFC1918 private IPv4 targets are accepted. Public addresses and IPv6 targets are rejected. Automatic discovery only finds networks assigned to interfaces visible inside the app's host network namespace. A default route does not mean every private subnet is reachable: the router must have routes and firewall rules permitting scans to those networks.

Scanning many /24 networks can take a long time. Start with one known reachable subnet and a small port list, then expand deliberately. Only scan networks and devices you own or are authorised to assess.

## Entities

- Aggregate: `sensor.netzwerk_ports`
- Per-host: `sensor.nmap_<ip_with_underscores>` (when enabled)

The aggregate sensor attributes include the discovered hosts, open TCP ports, scan time, scanned networks, and total open-port count. Port names are Nmap's service-database labels, not proof of the actual service running on a port.

These entities are published using the Home Assistant REST API; they are not Device Registry entries. To remove the aggregate sensor and all per-host sensor states created by HomeRadar, enable `delete_sensors` in the app configuration and start the app once. Cleanup mode skips scanning and exits when finished. Then disable `delete_sensors` again and start HomeRadar normally. Only the configured aggregate entity and entities beginning with the configured host-sensor prefix plus an underscore are removed.

## Configuration

See [app documentation](ha_nmap/DOCS.md) for all options and examples.

## Build

GitHub Actions builds multi-architecture images and publishes them to GitHub Container Registry (GHCR). The app manifest references:

`ghcr.io/benjaminschwarzmann/ha_nmap`

Enable **Settings → Actions → General → Workflow permissions → Read and write permissions** if the workflow needs package write access. After the first successful build, make the GHCR package public in the package settings if you want installations without authentication.

## License

MIT
