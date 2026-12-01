#!/bin/sh
# Lab inventory exporter: posts `shirudo-runtime upatch list --json` to the collector as one OTLP log record (event shirudo.upatch.inventory).
#
# This is lab tooling and lives OUTSIDE the host's signed config. Shirudo's own telemetry never names the upatches a host has loaded (the keepalive
# carries only their count and a digest), so this lists them. The collector side does not trust it: exposure.py recomputes the set digest from the
# list and accepts the list only if it equals the keepalive's set_sha256 (util/chain.c, chain_init_event).
#
# Environment (all optional): SHIRUDO_INVENTORY_ENDPOINT  https://10.0.2.2:14319/v1/logs   SHIRUDO_INVENTORY_CA  /etc/shirudo/otel/ca.pem
#                             SHIRUDO_INVENTORY_HOST      $(hostname)  (must equal the host.name the keepalive carries)
set -eu
ENDPOINT="${SHIRUDO_INVENTORY_ENDPOINT:-https://10.0.2.2:14319/v1/logs}"
CA="${SHIRUDO_INVENTORY_CA:-/etc/shirudo/otel/ca.pem}"
HOST="${SHIRUDO_INVENTORY_HOST:-$(hostname)}"
BODY="$(shirudo-runtime upatch list --json)"
# the body travels as one JSON string: escape backslashes, then quotes
ESC="$(printf '%s' "$BODY" | sed 's/\\/\\\\/g; s/"/\\"/g')"
NOW="$(date +%s)000000000"
curl -fsS --max-time 20 --cacert "$CA" -H 'Content-Type: application/json' --data-binary @- "$ENDPOINT" >/dev/null <<JSON
{"resourceLogs":[{"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"shirudo"}},{"key":"host.name","value":{"stringValue":"$HOST"}}]},"scopeLogs":[{"scope":{"name":"shirudo.upatch.inventory"},"logRecords":[{"timeUnixNano":"$NOW","observedTimeUnixNano":"$NOW","severityNumber":9,"severityText":"INFO","eventName":"shirudo.upatch.inventory","body":{"stringValue":"$ESC"}}]}]}]}
JSON
