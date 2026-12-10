# gpslint

Zero-dependency hardware GPS tracker protocol CLI, Go framing/checksum kernel (`pkg/frame` + `pkg/dict`), CRC-preserving PII/coordinate redactor, virtual moving-vehicle TCP/UDP simulator (`replay`), local stdio MCP server, and open-source golden conformance suite (`conformance` + `gpsconform`).

**[gpshook.dev](https://gpshook.dev)** (Live Hex Dissector) · **[Protocol Datasheets](https://gpshook.dev/docs)** · **[LLMs.txt](https://gpshook.dev/llms.txt)**

## Install

```bash
brew install dnoe/tap/gpslint
# or
go install github.com/dnoe/gpslint/cmd/gpslint@latest
go install github.com/dnoe/gpslint/cmd/gpsconform@latest
```

## Subcommands (`gpslint`)

```bash
# Auto-detect Teltonika Codec 8/8E/16/12, Queclink @Track, Concox GT06, or CalAmp LMDirect,
# verify CRC-16/IBM or CRC-ITU checksums, and print decoded GPS + AVL IO fields
gpslint decode 000000000000003608010000016b40d8ea3001...

# Verify packet framing, byte lengths, record counts, IMEI Luhn check digit & CRC in CI or from captures
gpslint check capture.hex

# Offline dictionary lookup for Teltonika AVL IO IDs, Queclink report types, GT06 protocols & IMEIs
gpslint explain IO:239
gpslint explain IO:385
gpslint explain GTFRI
gpslint explain 352093089123456

# Scrub IMEI and mask lat/lon coordinates while recomputing valid CRC-16/IBM or CRC-ITU checksums
gpslint redact capture.hex -o safe_fixture.hex

# Stream simulated moving-vehicle Teltonika/Queclink/GT06 packets against a local or remote TCP/UDP socket
gpslint replay --proto teltonika --imei 352093089123456 --target 127.0.0.1:5027 --count 10

# Optional hosted canonical JSON / GeoJSON decode bridge (https://gpshook.dev)
export GPSHOOK_API_KEY="gps_live_..."
gpslint parse capture.hex --api --format geojson

# Model Context Protocol (stdio JSON-RPC 2.0) server for coding & IoT agents
gpslint mcp
```

## Protocol Conformance Suite (`gpsconform` & `conformance`)

The `github.com/dnoe/gpslint/conformance` package embeds 50+ golden Teltonika, Queclink, GT06, CalAmp, CRC, ACK, and canonical JSON/GeoJSON fixtures and can be run against:

1. **Live production (`gpshook.dev` / `api.gpshook.dev`) — zero secrets, zero mutations:**

```bash
# Zero-auth public smoke, SEO/OpenAPI discovery, 403 fail-closed checks, 401 auth checks, & /v1/demo/inspect golden checks:
gpsconform --base-url https://api.gpshook.dev --web-url https://gpshook.dev --profile public

# With your own sandbox key (5 active devices / 50k packets/mo free; zero-cost profiles consume 0 quota):
export GPSHOOK_API_KEY="gps_test_..."
gpsconform --profile zero-cost --strict-billing
gpsconform --profile all --strict-billing
```

2. **Any pending staging or local `gpshookd` instance (including TCP `:5027` loopback):**

```bash
gpsconform --base-url http://127.0.0.1:8080 --tcp-addr 127.0.0.1:5027 --api-key "$GPSHOOK_API_KEY" --profile all --require-auth --strict-billing
```

## Protocol Datasheets & Calculators (`gpshook.dev/docs`)

- [Teltonika AVL IO ID Reference Table (420+ Parameters)](https://gpshook.dev/docs/teltonika-avl-io-id-reference-table)
- [Teltonika Codec 8 vs Codec 8 Extended Hex Breakdown](https://gpshook.dev/docs/teltonika-codec-8-vs-codec-8-extended-hex-breakdown)
- [Teltonika CRC-16/IBM Checksum Calculator & Algorithm](https://gpshook.dev/docs/teltonika-crc16-ibm-checksum-calculator)
- [Concox & Jimi GT06 Binary Protocol (`0x7878`) & CRC-ITU](https://gpshook.dev/docs/concox-gt06-binary-protocol-7878-crc-itu)
- [Queclink `@Track` ASCII Protocol (`GTFRI`) & `+SACK` Reference](https://gpshook.dev/docs/queclink-atrack-gtfri-ascii-protocol-and-sack)
- [Cold-Chain BLE EYE & 1-Wire Temperature Webhooks](https://gpshook.dev/docs/cold-chain-ble-1wire-temperature-webhooks)
- [Complete GPS Protocol Docs Index](https://gpshook.dev/docs) · [LLMs.txt](https://gpshook.dev/llms.txt)

## Exit Codes (`gpslint`)

- `0`: Valid packet framing, CRC checksum, and IMEI Luhn checks passed.
- `1`: Framing, length, record-count mismatch, `CRC-16/IBM` / `CRC-ITU` error, or invalid IMEI check digit detected.
- `2`: CLI usage, socket connection, or file I/O error.
- `3`: API spend cap / quota exceeded (`429`) or invalid API key (`401`).
