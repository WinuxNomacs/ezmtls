#!/bin/bash
# Runs inside the systemd container: set up a CA as the service user, install the generated unit,
# start it, and use it. Exits non-zero on the first failure.
set -euo pipefail
# Docker gives the container private mount propagation; systemd's own boot on a real host makes /
# shared, and LoadCredential needs that (its mount is made in a child namespace).
mount --make-rshared /
export EZMTLS_HOME=/var/lib/ezmtls/ca
export EZMTLS_ROOT_PASSPHRASE="scratch root passphrase"
export EZMTLS_CA_PASSPHRASE="scratch ca passphrase"
as_ezmtls() { runuser -u ezmtls -- env EZMTLS_HOME="$EZMTLS_HOME" \
    EZMTLS_ROOT_PASSPHRASE="$EZMTLS_ROOT_PASSPHRASE" EZMTLS_CA_PASSPHRASE="$EZMTLS_CA_PASSPHRASE" "$@"; }

install -d -o ezmtls -g ezmtls -m 0700 /var/lib/ezmtls
as_ezmtls ezmtls init Demo >/dev/null
as_ezmtls ezmtls issue server web --san api.internal >/dev/null
as_ezmtls ezmtls issue server ca-service --san ca.internal >/dev/null
TOKEN="$(as_ezmtls ezmtls token create device-1 --profile client | head -n1)"

# Generate the deployment the way a user would (as root, default --executable).
ezmtls nginx --out /root/deploy --no-compose --app-cert web --app-name api.internal \
    --app-upstream http://127.0.0.1:8000 --ca-service-cert ca-service --ca-name ca.internal >/dev/null
install -d -m 0700 /etc/ezmtls
printf '%s' "$EZMTLS_CA_PASSPHRASE" > /etc/ezmtls/ca_passphrase
cp /root/deploy/nginx-host/secrets/* /etc/ezmtls/
chmod 0600 /etc/ezmtls/*
cp /root/deploy/systemd/ezmtls-ca.service /etc/systemd/system/
systemctl daemon-reload
systemctl start ezmtls-ca.service

for _ in $(seq 1 60); do
    /opt/ezmtls/bin/python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/health', timeout=2)" 2>/dev/null && break
    sleep 0.5
done
SECRET="$(cat /etc/ezmtls/ca_proxy_secret)" TOKEN="$TOKEN" /opt/ezmtls/bin/python - <<'PY'
import json, os, urllib.request
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

health = urllib.request.urlopen("http://127.0.0.1:8080/health", timeout=5)
print("health:", health.status, json.load(health)["status"])
key = ec.generate_private_key(ec.SECP256R1())
csr = (x509.CertificateSigningRequestBuilder()
       .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "device-1")]))
       .sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM))
req = urllib.request.Request("http://127.0.0.1:8080/enroll", data=csr, method="POST", headers={
    "Authorization": f"Bearer {os.environ['TOKEN']}",
    "X-Ezmtls-Proxy-Secret": os.environ["SECRET"],
    "Content-Type": "application/x-pem-file",
})
print("enroll:", urllib.request.urlopen(req, timeout=10).status)
PY
# A folder the service created: UMask=0077 makes it owner-only (certificates are 0644 on purpose).
MODE="$(stat -c %a /var/lib/ezmtls/ca/issued/device-1)"
echo "new folder mode: $MODE"
[ "$MODE" = "700" ]
echo "restarts: $(systemctl show -p NRestarts --value ezmtls-ca.service)"
systemctl is-active ezmtls-ca.service
systemctl stop ezmtls-ca.service
echo "stopped: $(systemctl show -p Result --value ezmtls-ca.service)"
echo "exposure: $(systemd-analyze security --no-pager ezmtls-ca.service 2>/dev/null | tail -n1)"
echo "log:"; journalctl -u ezmtls-ca.service --no-pager -o cat | tail -n 8
