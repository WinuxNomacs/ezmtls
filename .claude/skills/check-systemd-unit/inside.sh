#!/bin/bash
# Runs inside the systemd container: set up a CA as the service user, install the generated unit,
# start it, and use it. Exits non-zero on the first failure.
set -euo pipefail
# Docker gives the container private mount propagation; systemd's own boot on a real host makes /
# shared, and LoadCredential needs that (its mount is made in a child namespace).
mount --make-rshared /
export EZCERTS_HOME=/var/lib/ezcerts/ca
export EZCERTS_ROOT_PASSPHRASE="scratch root passphrase"
export EZCERTS_CA_PASSPHRASE="scratch ca passphrase"
as_ezcerts() { runuser -u ezcerts -- env EZCERTS_HOME="$EZCERTS_HOME" \
    EZCERTS_ROOT_PASSPHRASE="$EZCERTS_ROOT_PASSPHRASE" EZCERTS_CA_PASSPHRASE="$EZCERTS_CA_PASSPHRASE" "$@"; }

install -d -o ezcerts -g ezcerts -m 0700 /var/lib/ezcerts
as_ezcerts ezcerts init Demo >/dev/null
as_ezcerts ezcerts issue server web --san api.internal >/dev/null
as_ezcerts ezcerts issue server ca-service --san ca.internal >/dev/null
TOKEN="$(as_ezcerts ezcerts token create device-1 --profile client | head -n1)"

# Generate the deployment the way a user would (as root, default --executable).
ezcerts nginx --out /root/deploy --no-compose --app-cert web --app-name api.internal \
    --app-upstream http://127.0.0.1:8000 --ca-service-cert ca-service --ca-name ca.internal >/dev/null
install -d -m 0700 /etc/ezcerts
printf '%s' "$EZCERTS_CA_PASSPHRASE" > /etc/ezcerts/ca_passphrase
cp /root/deploy/nginx-host/secrets/* /etc/ezcerts/
chmod 0600 /etc/ezcerts/*
cp /root/deploy/systemd/ezcerts-ca.service /etc/systemd/system/
systemctl daemon-reload
systemctl start ezcerts-ca.service

for _ in $(seq 1 60); do
    /opt/ezcerts/bin/python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/health', timeout=2)" 2>/dev/null && break
    sleep 0.5
done
SECRET="$(cat /etc/ezcerts/ca_proxy_secret)" TOKEN="$TOKEN" /opt/ezcerts/bin/python - <<'PY'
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
MODE="$(stat -c %a /var/lib/ezcerts/ca/issued/device-1)"
echo "new folder mode: $MODE"
[ "$MODE" = "700" ]
echo "restarts: $(systemctl show -p NRestarts --value ezcerts-ca.service)"
systemctl is-active ezcerts-ca.service
systemctl stop ezcerts-ca.service
echo "stopped: $(systemctl show -p Result --value ezcerts-ca.service)"
echo "exposure: $(systemd-analyze security --no-pager ezcerts-ca.service 2>/dev/null | tail -n1)"
echo "log:"; journalctl -u ezcerts-ca.service --no-pager -o cat | tail -n 8
