#!/usr/bin/env bash
# Production mode, end to end: the way an operator installs it. A database
# and a Keycloak of "their own" run beside this machine with their own
# certificates; `quantumradar setup` (from the image) checks them and
# writes the configuration as this user; `docker compose up` starts the
# server and worker from the image; `quantumradar doctor` inside the server
# must report healthy, and the console must answer at its public name.
#
# usage: scripts/ci/production-check.sh IMAGE
# IMAGE is a built server image, e.g. quantumradar-server:local. The name
# host.docker.internal must resolve to 127.0.0.1 on this machine (CI adds
# it to /etc/hosts). Uses ports 8443, 9443, 10443, 18443 and 55433, and
# removes everything it started when it ends.
set -euo pipefail
[ $# -eq 1 ] || { sed -n '2,13p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }
image=$1
release=v0.0.0
production=ghcr.io/rockstarravo/quantumradar-server:$release
# The same images the quickstart pins.
postgres=docker.io/library/postgres:16-trixie@sha256:ce81150802644ddfac1db4da9e63be6f2a3818aa6ee98a7a28838aeea65dc37a
keycloak=docker.io/keycloak/keycloak:26.8.2@sha256:b12c63c23040beff917078db3d32acfefae21383dc96362cd4b47dd7a9e3ec43
issuer=https://host.docker.internal:18443/realms/quantumradar

if [ "$(getent hosts host.docker.internal | awk '{print $1}')" != 127.0.0.1 ]; then
	echo "host.docker.internal must resolve to 127.0.0.1 here; add it to /etc/hosts" >&2
	exit 2
fi
work=$(mktemp -d)
cleanup() {
	status=$?
	if [ "$status" -ne 0 ] && [ -f "$work/qr/compose.yaml" ]; then
		(cd "$work/qr" && docker compose logs --no-color --tail 100) || true
	fi
	if [ -f "$work/qr/compose.yaml" ]; then
		(cd "$work/qr" && docker compose down) || true
	fi
	docker rm -f qr-production-postgres qr-production-keycloak > /dev/null 2>&1 || true
	docker rmi "$production" > /dev/null 2>&1 || true
	rm -rf "$work"
	exit "$status"
}
trap cleanup EXIT
umask 077

# The tools come from the image, as an operator would take them from the
# release.
docker tag "$image" "$production"
container=$(docker create "$production")
docker cp -q "$container:/usr/local/bin/quantumradar" "$work/quantumradar"
docker cp -q "$container:/usr/local/bin/server" "$work/server"
docker rm "$container" > /dev/null

# Certificates, the collector issuer and a realm with its web client's
# secret, as the operator's own PKI and Keycloak would provide them.
"$work/server" init -dir "$work/init" -realm deploy/keycloak/quantumradar-realm.json \
	-public-origin https://radar.example.test:10443 -host radar.example.test > /dev/null
mkdir "$work/keycloak"
(
	cd "$work/keycloak"
	openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 \
		-subj /CN=keycloak-ca -keyout ca.key -out ca.pem 2> /dev/null
	openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
		-subj /CN=host.docker.internal -keyout tls.key -out tls.csr 2> /dev/null
	printf 'subjectAltName=DNS:host.docker.internal\nextendedKeyUsage=serverAuth\n' > ext
	openssl x509 -req -in tls.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 1 \
		-extfile ext -out tls.pem 2> /dev/null
	# Keycloak runs as its own user and must read these.
	chmod 0755 . && chmod 0644 tls.pem tls.key
)
chmod 0644 "$work/init/keycloak/quantumradar-realm.json"
chmod 0755 "$work" "$work/init" "$work/init/keycloak"

password=$(cat "$work/init/postgres/password")
docker run -d --name qr-production-postgres -p 55433:5432 \
	-e POSTGRES_USER=quantumradar -e POSTGRES_DB=quantumradar -e POSTGRES_PASSWORD="$password" \
	"$postgres" > /dev/null
docker run -d --name qr-production-keycloak -p 18443:18443 \
	-v "$work/keycloak:/certs:ro" \
	-v "$work/init/keycloak/quantumradar-realm.json:/opt/keycloak/data/import/realm.json:ro" \
	-e KC_HOSTNAME=https://host.docker.internal:18443 -e KC_HTTPS_PORT=18443 -e KC_HTTP_ENABLED=false \
	-e KC_HTTPS_CERTIFICATE_FILE=/certs/tls.pem -e KC_HTTPS_CERTIFICATE_KEY_FILE=/certs/tls.key \
	"$keycloak" start-dev --import-realm > /dev/null
printf 'postgres://quantumradar:%s@host.docker.internal:55433/quantumradar\n' "$password" > "$work/database-url"
timeout 300 sh -c "until curl --noproxy '*' -fs -o /dev/null --cacert '$work/keycloak/ca.pem' $issuer/.well-known/openid-configuration; do sleep 3; done"
timeout 120 sh -c 'until docker exec qr-production-postgres pg_isready -q -U quantumradar; do sleep 2; done'

"$work/quantumradar" setup -no-input -dir "$work/qr" -release "$release" \
	-public-name radar.example.test \
	-tls-cert "$work/init/server/tls.pem" -tls-key "$work/init/server/tls.key" \
	-tls-ca "$work/init/public/ca.pem" \
	-issuer-chain "$work/init/server/issuer.pem" -issuer-key "$work/init/server/issuer.key" \
	-collector-root "$work/init/server/client-ca.pem" \
	-database-url-file "$work/database-url" \
	-oidc-issuer "$issuer" -oidc-ca "$work/keycloak/ca.pem" \
	-oidc-client-secret-file "$work/init/server/web-client-secret"

cd "$work/qr"
test "$(stat -c %a .)" = 700
test "$(stat -c %a .env)" = 600
docker compose config --quiet
docker compose up -d
test "$(docker compose exec -T server id -u)" = "$(id -u)"
# The server applies the migrations when it starts; doctor fails until then.
timeout 120 sh -c 'until docker compose exec -T server quantumradar doctor > /dev/null; do sleep 3; done'
docker compose exec -T server quantumradar doctor
curl --noproxy '*' -fsS -o /dev/null --cacert "$work/init/public/ca.pem" \
	--resolve radar.example.test:10443:127.0.0.1 https://radar.example.test:10443/
echo "production mode: healthy"
