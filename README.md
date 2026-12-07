# By Moon VPN (Android / Jetpack Compose)

Native Kotlin and Jetpack Compose Android rewrite of the By Moon VPN client with an integrated Trojan-over-TLS-WebSocket TUN engine.

## Features
- **Brand & Profile UI**: Midnight navy Material 3 RTL interface (`ByMoonVpnTheme`) displaying the `عرض يوتيوب` profile, live connection duration, and upload/download telemetry.
- **Bundled Profile Parser (`ConfigManager`)**: Parses `app/src/main/assets/profile.json` for Trojan, TLS SNI, and WebSocket transport metadata, viewable via the expandable profile details card.
- **Trojan/WebSocket + TUN Engine (`MoonVpnService`, `TunPacketEngine`, `TrojanWebSocketClient`)**: Requests Android `VpnService` authorization, verifies TLS+SNI+WebSocket `101 Switching Protocols` handshakes on protected sockets, establishes the TUN interface, and tunnels IPv4 TCP and UDP/DNS traffic over Trojan framing.

## Build
- Standard Android Gradle Kotlin DSL (`compileSdk = 36`, `minSdk = 23`, Jetpack Compose + Material 3).

## MOON VLESS Proxy / Payload profile

An import-ready corrected profile is included as `MOON_VPN_VLESS_PROXY_PROFILE.json`.
The profile editor now exposes Proxy enable/disable, Proxy host, injection SNI, and
Payload / HTTP Headers fields. `[crlf]` line separators are retained in exports and
converted to CRLF when parsed.

Important: this project revision persists and edits injection settings, but its
network transport has not yet been wired to open an HTTP CONNECT proxy tunnel.
The Proxy toggle therefore does not yet change the live socket route. Do not treat
the imported profile as a working proxy connection until that transport layer is
implemented and tested against the provider.
