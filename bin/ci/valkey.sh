#!/usr/bin/env bash
# valkey.sh: run the shared call limit against a real Valkey in a container. Used by the
# valkey CI job; runs anywhere with Docker. Publishes no host ports and uses its own network.
#
# The gateway's Valkey user may run only INCR and EXPIRE on keys under its prefix, the least
# a deployment needs. The TestValkey Go test counts through it, checks a wrong password, and
# this script then checks the counter keys expire.
#
# Everything here is throwaway: the passwords are fixed values for a container that lives
# for one run on a private network.
set -euo pipefail

suffix="${CI_JOB_ID:-local$$}"
net="ubixgate-valkey-$suffix"
valkey_c="ubixgate-valkey-$suffix"
VALKEY_IMAGE="${VALKEY_IMAGE:-valkey/valkey:8}"
GO_IMAGE="${GO_IMAGE:-golang:1.27}"
admin=valkey-admin
pass=gate-pass

cleanup() {
	local rc=$?
	docker rm -f "$valkey_c" >/dev/null 2>&1 || true
	docker network rm "$net" >/dev/null 2>&1 || true
	exit "$rc"
}
trap cleanup EXIT

cli() { docker exec "$valkey_c" valkey-cli --no-auth-warning -a "$admin" "$@"; }

docker network create "$net" >/dev/null
docker run -d --name "$valkey_c" --network "$net" --network-alias valkey "$VALKEY_IMAGE" \
	valkey-server --requirepass "$admin" >/dev/null
for _ in $(seq 1 30); do
	cli ping 2>/dev/null | grep -q PONG && break
	sleep 1
done
cli info server | grep -E '^valkey_version'
cli acl setuser gate on ">$pass" '~gw:*' +incr +expire >/dev/null

mkdir -p "$HOME/.cache/ubixgate-go"
docker run --rm --network "$net" -v "$PWD:/src" -w /src --user "$(id -u):$(id -g)" \
	-v "$HOME/.cache/ubixgate-go:/cache" \
	-e HOME=/tmp -e GOCACHE=/cache/build -e GOMODCACHE=/cache/mod -e GOFLAGS=-buildvcs=false \
	-e VALKEY_ADDR=valkey:6379 -e VALKEY_PASSWORD="$pass" \
	"$GO_IMAGE" go test -count=1 -v -run TestValkey ./test | tee valkey-output.txt
grep -qF -- "--- PASS: TestValkey" valkey-output.txt || { echo "valkey: TestValkey did not pass"; exit 1; }

# The counter key carries an expiry of at most two minutes. (The test's other user name
# holds CR LF on purpose, so only alice's key is read back here.)
key=$(cli --scan --pattern 'gw:limit:alice@example.com:*')
[ -n "$key" ] || { echo "valkey: no counter key for alice"; exit 1; }
ttl=$(cli ttl "$key")
[ "$ttl" -gt 0 ] && [ "$ttl" -le 120 ] || { echo "valkey: key $key has ttl $ttl"; exit 1; }
echo "valkey: the shared call limit worked against Valkey with a least-privilege user."
