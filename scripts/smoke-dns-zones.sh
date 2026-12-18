#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Isolated live DNS ingress/reply-source checks. Requires Go, Docker Compose and jq.
# Uses the published appliance plus dnsmasq for runtime dependencies; builds
# today's Go backend into a unique image. No public DNS or host ports are used.
set -euo pipefail

ROOT=$(git rev-parse --show-toplevel)
mkdir -p "$ROOT/build"
WORK_DIR=$(mktemp -d "$ROOT/build/dns-zones.XXXXXX")
SMOKE_PROJECT="dns-zones-$(date +%s)-$$"
COMPOSE_FILE="$ROOT/deploy/docker-compose.smoke.yml:$WORK_DIR/compose.yml"
RUNTIME_IMAGE=${DNS_SMOKE_RUNTIME_IMAGE:-ghcr.io/tonylturner/containd:latest}
# shellcheck source=scripts/smoke-lib.sh
source "$ROOT/scripts/smoke-lib.sh"
# shellcheck source=scripts/config-revision.sh
source "$ROOT/scripts/config-revision.sh"
cleanup() {
  local rc=$?
  trap - EXIT
  compose logs --no-color >"$WORK_DIR/compose.log" 2>&1 || rc=2
  compose down --volumes --remove-orphans >"$WORK_DIR/cleanup.log" 2>&1 || rc=2
  echo "DNS smoke exit=$rc; diagnostics: $WORK_DIR"
  exit "$rc"
}
trap cleanup EXIT
for tool in go docker jq; do
  command -v "$tool" >/dev/null
done
mkdir -p "$WORK_DIR/data"
ARCH=$(docker info --format '{{.Architecture}}')
case "$ARCH" in
  aarch64 | arm64) ARCH=arm64 ;;
  x86_64 | amd64) ARCH=amd64 ;;
  *) echo "Unsupported Docker architecture: $ARCH" >&2; exit 2 ;;
esac
GOFLAGS=-mod=mod GOOS=linux GOARCH="$ARCH" CGO_ENABLED=0 go build -o "$WORK_DIR/containd" ./cmd/containd
printf 'FROM %s\nUSER root\nRUN apk add --no-cache dnsmasq\nCOPY containd /usr/bin/containd\n' \
  "$RUNTIME_IMAGE" >"$WORK_DIR/Dockerfile"
docker build -t "containd/dns-zones:$SMOKE_PROJECT" "$WORK_DIR"

# Random private prefixes; Docker rejects overlap rather than touching existing
# networks. All three networks have deterministic IPv4 and IPv6 destinations.
OCTET=$(( $(od -An -N1 -tu1 /dev/urandom) % 200 + 20 ))
V6=$(printf '%x' "$OCTET")
cat >"$WORK_DIR/compose.yml" <<EOF
services:
  engine:
    image: containd/dns-zones:$SMOKE_PROJECT
    ports: !reset []
    volumes: !override
      - $WORK_DIR/data:/data
    networks: !override
      lan_net:
        interface_name: lan1
        ipv4_address: 10.$OCTET.1.2
        ipv6_address: fd72:$V6:1::2
      wan_net:
        interface_name: wan
        ipv4_address: 10.$OCTET.2.2
        ipv6_address: fd72:$V6:2::2
  lan_client:
    volumes: !reset []
    networks: !override
      lan_net:
        ipv4_address: 10.$OCTET.1.3
        ipv6_address: fd72:$V6:1::3
  wan_server:
    command: ["sleep", "infinity"]
    volumes: !reset []
    networks: !override
      wan_net:
        ipv4_address: 10.$OCTET.2.3
        ipv6_address: fd72:$V6:2::3
  late_client:
    image: python:3-alpine
    command: ["sleep", "infinity"]
    networks:
      late_net:
        ipv4_address: 10.$OCTET.3.3
        ipv6_address: fd72:$V6:3::3
  upstream:
    image: python:3-alpine
    command: ["python", "-u", "/upstream.py"]
    volumes:
      - $WORK_DIR/upstream.py:/upstream.py:ro
    networks:
      lan_net:
        ipv4_address: 10.$OCTET.1.4
        ipv6_address: fd72:$V6:1::4
  control:
    image: python:3-alpine
    command: ["sleep", "infinity"]
    network_mode: "service:engine"
networks:
  lan_net:
    enable_ipv6: true
    ipam:
      config: !override
        - subnet: 10.$OCTET.1.0/24
        - subnet: fd72:$V6:1::/64
  wan_net:
    enable_ipv6: true
    ipam:
      config: !override
        - subnet: 10.$OCTET.2.0/24
        - subnet: fd72:$V6:2::/64
  late_net:
    enable_ipv6: true
    ipam:
      config:
        - subnet: 10.$OCTET.3.0/24
        - subnet: fd72:$V6:3::/64
EOF
cat >"$WORK_DIR/upstream.py" <<'PY'
import socket
import socketserver
import struct
import threading

def answer(q):
    # Preserve only the question, not dnsmasq's additional EDNS OPT record.
    end = 12
    while q[end]:
        end += 1 + q[end]
    end += 5
    reply = q[:2] + struct.pack("!5H", 0x8180, 1, 1, 0, 0) + q[12:end]
    reply += b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 0, 4)
    return reply + socket.inet_aton("192.0.2.123")

class UDP(socketserver.BaseRequestHandler):
    def handle(self):
        q, sock = self.request
        sock.sendto(answer(q), self.client_address)

class TCP(socketserver.StreamRequestHandler):
    def handle(self):
        header = self.rfile.read(2)
        if len(header) != 2:
            return
        q = self.rfile.read(struct.unpack("!H", header)[0])
        reply = answer(q)
        self.wfile.write(struct.pack("!H", len(reply)) + reply)

udp = socketserver.ThreadingUDPServer(("0.0.0.0", 5354), UDP)
tcp = socketserver.ThreadingTCPServer(("0.0.0.0", 5354), TCP)
threading.Thread(target=udp.serve_forever, daemon=True).start()
tcp.serve_forever()
PY
cat >"$WORK_DIR/probe.py" <<'PY'
import secrets
import socket
import struct
import sys

addr, proto, expected = sys.argv[1:]
family = socket.AF_INET6 if ":" in addr else socket.AF_INET
kind = socket.SOCK_STREAM if proto == "tcp" else socket.SOCK_DGRAM
name = secrets.token_hex(8).encode()
qid = secrets.token_bytes(2)
q = qid + struct.pack("!5H", 0x100, 1, 0, 0, 0)
q += bytes([len(name)]) + name + b"\x05smoke\x00\x00\x01\x00\x01"

def exact(sock, count):
    result = b""
    while len(result) < count:
        part = sock.recv(count - len(result))
        if not part:
            raise AssertionError("truncated TCP response")
        result += part
    return result

with socket.socket(family, kind) as s:
    s.settimeout(3)
    try:
        if proto == "tcp":
            s.connect((addr, 53))
            s.sendall(struct.pack("!H", len(q)) + q)
            reply = exact(s, struct.unpack("!H", exact(s, 2))[0])
            source = s.getpeername()[0]
        else:
            s.sendto(q, (addr, 53))
            reply, peer = s.recvfrom(4096)
            source = peer[0]
    except socket.timeout:
        if expected != "deny":
            raise
        print(f"PASS deny {proto} {addr}: timeout")
        sys.exit(0)
    assert expected == "allow", "denied query answered"
    assert source == addr, (source, addr)
    assert reply[:2] == qid and reply[3] & 15 == 0, reply.hex()
    assert struct.unpack("!H", reply[6:8])[0] == 1, reply.hex()
    assert reply.endswith(socket.inet_aton("192.0.2.123")), reply.hex()
    print(f"PASS allow {proto} {addr}: deterministic answer, matching source")
PY
compose up -d --no-build engine lan_client wan_server late_client upstream control
# Stream local request files into in-container curl; response revisions stay local.
inside_curl() {
  local args=(--max-time 30 --connect-timeout 5) arg file=""
  for arg in "$@"; do
    if [[ $arg == @* ]]; then file=${arg#@}; args+=("@-"); else args+=("$arg"); fi
  done
  if [[ -n $file ]]; then
    compose exec -T engine curl "${args[@]}" <"$file"
  else
    compose exec -T engine curl "${args[@]}" </dev/null
  fi
}
BASE=http://127.0.0.1:18080/api/v1
for _ in $(seq 1 60); do
  if inside_curl -fsS "$BASE/health" >/dev/null 2>&1; then break; fi
  sleep 2
done
inside_curl -fsS "$BASE/health" >"$WORK_DIR/health.json"
compose exec -T engine dnsmasq --version >"$WORK_DIR/dnsmasq-version.txt"
AUTH="Authorization: Bearer devtoken"
cas_read "$WORK_DIR/revision" inside_curl -fsS -H "$AUTH" "$BASE/config" >"$WORK_DIR/initial.json"
jq --arg lan "10.$OCTET.1.2/24" --arg wan "10.$OCTET.2.2/24" \
  --arg late "10.$OCTET.3.2/24" --arg lan6 "fd72:$V6:1::2/64" \
  --arg wan6 "fd72:$V6:2::2/64" --arg late6 "fd72:$V6:3::2/64" \
  --arg secondary "10.$OCTET.1.9/24" --arg upstream "10.$OCTET.1.4@5354" '
  .zones=[{name:"lan"},{name:"wan"}]
  | .interfaces=[
    {name:"lan1",zone:"lan",addresses:[$lan,$lan6,$secondary]},
    {name:"wan",zone:"wan",addresses:[$wan,$wan6]},
    {name:"late1",zone:"lan",addresses:[$late,$late6]}]
  | .system.mgmt.httpListenAddr=":18080"
  | .system.mgmt.listenAddr=":18080"
  | .dataplane.enforcement=true
  | .dataplane.enforceTable="containd"
  | .firewall.defaultAction="DENY"
  | .firewall.rules=[]
  | .firewall.nat={enabled:false}
  | .services.dns={enabled:true,listenZones:["lan"],upstreamServers:[$upstream]}
  ' "$WORK_DIR/initial.json" >"$WORK_DIR/scoped.json"
save_commit() {
  cas_write "$WORK_DIR/revision" inside_curl -fsS -H "$AUTH" -H 'Content-Type: application/json' \
    -X POST --data-binary @"$1" "$BASE/config" >"$WORK_DIR/save.json"
  cas_write "$WORK_DIR/revision" inside_curl -fsS -H "$AUTH" \
    -X POST "$BASE/config/commit" >"$WORK_DIR/commit.json"
  jq -e '.status == "committed"' "$WORK_DIR/commit.json" >/dev/null
}
save_commit "$WORK_DIR/scoped.json"
for _ in $(seq 1 30); do
  if compose exec -T engine nft list table inet containd_policy >"$WORK_DIR/nft.txt" 2>/dev/null &&
    grep -q 'udp dport 53 accept' "$WORK_DIR/nft.txt"; then break; fi
  sleep 1
done
grep -q 'udp dport 53 accept' "$WORK_DIR/nft.txt"
probe() { compose exec -T "$1" python - "$2" "$3" "$4" <"$WORK_DIR/probe.py"; }
# Readiness uses a fresh query each time, including the secondary IPv4 address.
for _ in $(seq 1 30); do
  if probe lan_client "10.$OCTET.1.9" udp allow >"$WORK_DIR/ready.log" 2>&1; then break; fi
  sleep 1
done
cat "$WORK_DIR/ready.log"
probe lan_client "10.$OCTET.1.9" udp allow
for proto in udp tcp; do
  for addr in "10.$OCTET.1.9" "fd72:$V6:1::2" "10.$OCTET.2.2" "fd72:$V6:2::2"; do
    if [[ $addr == "10.$OCTET.2.2" || $addr == "fd72:$V6:2::2" ]]; then
      # Loopback is always admitted. Prove the exact denied destination's
      # listener is answering immediately before each deny, not just its peer.
      probe control "$addr" "$proto" allow
      probe wan_server "$addr" "$proto" deny
    else
      probe lan_client "$addr" "$proto" allow
    fi
  done
done
docker network connect --ip "10.$OCTET.3.2" --ip6 "fd72:$V6:3::2" \
  --driver-opt com.docker.network.endpoint.ifname=late1 \
  "${SMOKE_PROJECT}_late_net" "$(compose ps -q engine)"
sleep 3
for proto in udp tcp; do
  probe late_client "10.$OCTET.3.2" "$proto" allow
  probe late_client "fd72:$V6:3::2" "$proto" allow
done
jq '.services.dns.listenZones=[]' "$WORK_DIR/scoped.json" >"$WORK_DIR/empty.json"
save_commit "$WORK_DIR/empty.json"
sleep 3
for proto in udp tcp; do
  probe lan_client "10.$OCTET.1.9" "$proto" allow
  probe lan_client "fd72:$V6:1::2" "$proto" allow
  probe wan_server "10.$OCTET.2.2" "$proto" allow
  probe wan_server "fd72:$V6:2::2" "$proto" allow
done
echo "PASS DNS zones: scoped dual-stack UDP/TCP, secondary reply source, late attachment, empty scope"
