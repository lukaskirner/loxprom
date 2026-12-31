# loxprom

Single-binary Prometheus exporter for a Loxone Miniserver (Gen 2). It logs in over the
Miniserver's WebSocket (`wss://`, token auth), subscribes to push events and serves the
latest values on `/metrics`. Scrapes never touch the Miniserver.

## Run

```sh
export LOXONE_PASSWORD=...            # env only, never a CLI flag
loxprom --host 192.168.1.5 --user prometheus \
        --tls-server-name 192-168-1-5.<serial>.dyndns.loxonecloud.com
```

| Flag | Env | Default |
|---|---|---|
| `--host` | `LOXONE_HOST` | required |
| `--port` | `LOXONE_PORT` | `443` |
| `--user` | `LOXONE_USER` | required |
| – | `LOXONE_PASSWORD` | required |
| `--listen` | `LOXPROM_LISTEN` | `0.0.0.0:9876` |
| `--tls-server-name` | `LOXONE_TLS_SERVER_NAME` | the `--host` value |
| `--tls-insecure` | `LOXONE_TLS_INSECURE` | off (verify certificate) |
| `--structure-poll-secs` | `LOXONE_STRUCTURE_POLL_SECS` | `60` |
| `--timezone` | `LOXONE_TIMEZONE` | `UTC` |
| `--client-uuid` | `LOXONE_CLIENT_UUID` | `ac698236-d3e1-4114-9af52d6616c1b6bf` |

Set the IANA time zone to match the Miniserver, for example `Europe/Vienna`.
This affects only the conversion of configuration modification times to Unix seconds.
Ambiguous or nonexistent times during daylight saving transitions produce a warning and
a zero timestamp. Invalid zone names prevent startup.

Use a dedicated read-only Miniserver user. After repeated failed logins Loxone locks the
user, so the exporter waits 5 minutes after an authentication failure before retrying.
This includes connections the Miniserver closes because the user is locked out or disabled.

For other connection failures, including server errors during login (for example 503 while
the Miniserver boots), retries start at one second and double up to 60 seconds.
Each delay includes up to 20% extra random time within that cap. The delay resets after
five minutes on a single connection, measured from the first confirmed subscription.
Short connections therefore keep slowing down retries even when login succeeds.

The exporter sends the same client UUID on every login so the Miniserver can recognise it.
Set `LOXONE_CLIENT_UUID` to a different UUID for each exporter if several connect to the
same Miniserver.

It refreshes its login token at half the remaining lifetime, at least daily and at most
every 5 minutes.

## Metrics

The exporter derives metric names from control names in `LoxAPP3.json`. It ignores text state updates.
Numeric states named `error` are omitted from `/metrics` regardless of their value.

- `loxone_value_<control>{state,room,category,type}`: numeric states, plain gauge, no units.
- Health (alert on these): `loxone_connected`, `loxone_last_event_timestamp_seconds`,
  `loxone_reconnects_total`, `loxone_auth_failures_total`, `loxone_skipped_events_total`,
  `loxone_structure_last_modified_timestamp_seconds`.

Example: a control "Wohnzimmer / Temperatur" with state `tempActual` in room "Wohnzimmer" becomes
`loxone_value_wohnzimmer_temperatur{state="tempActual",room="Wohnzimmer",category="Klima",type="IRoomControllerV2"}`.

Name normalization: lowercase; `ä ö ü ß` become `ae oe ue ss`; other diacritics are stripped;
every other run of characters becomes one `_`. Controls whose name normalizes to nothing are
skipped (with a warning). Two states that would produce identical series get `_2`, `_3`, ...
appended to the name, ordered by UUID, with a warning in the log. Renaming a control in Loxone
Config therefore renames its metric.

**The Miniserver user needs access to the controls.** Loxone filters `LoxAPP3.json` by user
rights; a user without access gets an empty `controls` section and the exporter logs
`loaded structure: 0 states`.

## Monitoring and troubleshooting

- `loxone_connected` becomes 1 after the Miniserver confirms the subscription.
  A rejection or a 15-second subscription timeout triggers reconnection and increments
  `loxone_subscription_failures_total`. Writes also time out after 15 seconds.
  Cached readings remain available during outages. Check this gauge alongside scrape health.
- `loxone_events_received_total` counts numeric events once per incoming event,
  including unknown UUIDs. One UUID can supply readings to multiple controls.
- `loxone_structure_states` counts distinct mapped UUIDs. If it is zero, check user rights.
  An empty controls object clears the exported readings.
- `loxone_structure_reload_failures_total` counts failed configuration checks and reloads.
  On invalid data or timeout, the exporter retains the previous configuration and retries
  on the next poll. A valid replacement removes obsolete series and renews the subscription.

Restrict HTTP access to trusted scrapers.

To check a Compact installation, confirm a nonzero state count and `loxone_connected 1`,
then compare two scrapes around a known control change. During a planned restart, confirm
that the connection gauge falls to zero and recovers with fresh readings.

## Docker

Multi-arch images (`linux/amd64`, `linux/arm64`) are published to GHCR by CI:
`latest` from `main`, semver tags from `v*` git tags, plus `sha-<commit>`.

```sh
# Export LOXONE_PASSWORD first and replace <serial> with your serial number.
docker run -d -p 9876:9876 -e LOXONE_HOST=192.168.1.5 -e LOXONE_USER=prometheus \
  -e LOXONE_TLS_SERVER_NAME="192-168-1-5.<serial>.dyndns.loxonecloud.com" \
  -e LOXONE_TIMEZONE=Europe/Vienna -e LOXONE_PASSWORD ghcr.io/lukaskirner/loxprom:latest
```

## Build

```sh
cargo build --release                                   # normal binary
CC_aarch64_unknown_linux_musl=musl-gcc \
  cargo build --release --target aarch64-unknown-linux-musl   # static (needs musl-tools)
```

## Verification

Run the following checks with Rust stable and Prometheus tools installed.
Omit the `PROMTOOL` variable to run the Rust tests alone.

```sh
cargo clippy --locked --all-targets -- -D warnings
PROMTOOL=promtool cargo test --locked
curl -fsS http://localhost:9876/metrics | promtool check metrics
```
