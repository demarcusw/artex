#!/usr/bin/env bash
# Start the ARTEX and URL Analyzer stacks together, joined by the
# artex-analyzer-link network (docker-compose.link.yml here, compose.link.yml
# in the analyzer repository). ARTEX reaches the analyzer at
# http://analyzer-web/ and the analyzer's flask-app reaches ARTEX at
# http://artex:8787.
#
#   ./start-linked.sh                                   # analyzer in ../analyzer
#   ANALYZER_DIR=/path/to/analyzer ./start-linked.sh
set -euo pipefail

ARTEX_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ANALYZER_DIR="$(cd "${ANALYZER_DIR:-$ARTEX_DIR/../analyzer}" && pwd)"
NETWORK="artex-analyzer-link"

for f in "$ARTEX_DIR/.env.safe" "$ANALYZER_DIR/start.sh" "$ANALYZER_DIR/compose.link.yml"; do
    if [ ! -f "$f" ]; then
        echo "start-linked: missing $f" >&2
        exit 1
    fi
done

# --internal: the link gives neither stack a route out; both keep their own.
if ! internal=$(docker network inspect -f '{{.Internal}}' "$NETWORK" 2>/dev/null); then
    docker network create --internal "$NETWORK" >/dev/null
elif [ "$internal" != true ]; then
    echo "start-linked: network $NETWORK exists but is not --internal; remove it and rerun" >&2
    exit 1
fi

# Prefix each output line with its stack name, flushing per line.
tag() { awk -v t="[$1] " '{ print t $0; fflush() }'; }

# Both stacks start in parallel. --wait returns once every service is healthy
# (or a one-shot job has completed), so the exit status means "up".
(
    cd "$ANALYZER_DIR"
    COMPOSE_FILE="$ANALYZER_DIR/docker-compose.yml:$ANALYZER_DIR/compose.link.yml" \
        ./start.sh -d --wait 2>&1 | tag analyzer
) &
analyzer=$!
(
    docker compose --env-file "$ARTEX_DIR/.env.safe" \
        -f "$ARTEX_DIR/docker-compose.safe.yml" -f "$ARTEX_DIR/docker-compose.link.yml" \
        up -d --build --wait 2>&1 | tag artex
) &
artex=$!

status=0
wait "$analyzer" || status=1
wait "$artex" || status=1
if [ "$status" -ne 0 ]; then
    echo "start-linked: a stack failed to start; see the output above" >&2
    exit 1
fi

echo "On $NETWORK: $(docker network inspect -f '{{range .Containers}}{{.Name}} {{end}}' "$NETWORK")"
echo "ARTEX:    http://127.0.0.1:8787 (reaches the analyzer at http://analyzer-web/)"
echo "Analyzer: http://localhost:8080 (flask-app reaches ARTEX at http://artex:8787)"
