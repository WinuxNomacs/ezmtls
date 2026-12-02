# Devices: enroll, renew, revoke

A fleet of devices (sensors, agents, services) each needs its own client certificate, with its key made
on the device, renewed before it expires, and withdrawn when the device is lost. The CA service does
this over EST; the device side is `ezmtls est`, or any EST client.

## On the CA host

Run the CA service behind nginx (see [nginx in front of your app](nginx.md)), then create a one-time
token per device. The token fixes the certificate's name and lifetime; it is valid for 24 hours by
default and works once.

```
ezcerts token create sensor-7 --profile client --days 30
```

Hand the token to the device by whatever channel you trust for provisioning (it is only useful once,
and only for that name).

## On the device: the first certificate

```
export EZMTLS_EST_TOKEN=ezm_...                 # or be prompted
ezmtls est enroll https://ca.internal:8443 sensor-7 --ca ca.crt --out sensor.pem
```

The key is made on the device and never leaves it. `sensor.pem` (key, certificate, intermediate,
readable by its owner only on Linux and macOS) is what the device's software uses:

```python
from ezmtls.tls import client_context

ctx = client_context("sensor.pem", ca="ca.crt")
```

On Windows, secure the folder yourself ([Securing files on Windows](../security.md#securing-files-on-windows)).

## Renewing

Certificates are short-lived on purpose, so devices renew themselves: once less than a third of the
lifetime is left (the default 30-day certificates: in their last 10 days, which is also the CA
service's default `--renew-window-days`), with their current certificate.

```
# a long-running service (systemd, a container): renews when due, retries failures, logs each step
ezmtls est keep https://ca.internal:8443 --cert sensor.pem --ca ca.crt

# or a daily scheduled task: renews only when due
ezmtls est renew https://ca.internal:8443 --cert sensor.pem --ca ca.crt --if-due
```

A new key is made and `sensor.pem` is replaced in one step, so a crash never leaves a broken file. A CA
service that cannot be reached is retried every five minutes (louder in the log once the certificate
has expired).

A lost answer is not lost for good: the new key waits in `sensor.pem.pending` (owner-only, encrypted
like the key) until the new certificate is saved. If the answer never arrives (a timeout, a network
drop) or the save fails, the next attempt asks again with the same key, and the CA answers with the
certificate it already issued. `ezmtls est enroll` does the same: run it again with the same token.
This does not work with `ezcerts serve --revoke-on-renew` (the old certificate is revoked as soon as
the new one is issued, so it cannot ask again) or for keys the CA made (`--server-key`).

In Python, run the renewer in a background thread and reload your contexts when it renews:

```python
from ezmtls.est import ESTClient
from ezmtls.renew import Renewer

renewer = Renewer(
    ESTClient("https://ca.internal:8443", ca="ca.crt"),
    "sensor.pem",
    on_renewed=lambda enrollment: reload_contexts(),
)
renewer.start()  # renewer.stop() at shutdown; renewer.last_error for a health check
```

- **Keys that cannot change** (in a TPM or secure element): `--same-key`, if the CA service runs with
  `--allow-same-key-renewal`.
- **Devices that cannot make keys**: enroll with `--server-key`; the CA makes the key and sends it over
  TLS (and keeps a copy). Prefer device-made keys when possible.

## Refusing revoked servers

Devices can check the servers they talk to against the CA's CRLs too:

```
# daily:
ezmtls crl fetch https://ca.internal:8443 --ca ca.crt --out crl-bundle.pem --if-due
```

In Python, `ezmtls.crl.CRLCache` does the same and builds the context; it decides what happens if the CRLs
cannot be refreshed before they expire ([Clients](clients.md#refusing-revoked-servers-crls)).

## Losing a device

```
ezcerts revoke sensor-7 --reason key_compromise
```

The CRL is published at once; nginx and the CA service apply it within seconds, and the device can no
longer connect or renew.

## Other EST clients

The service speaks standard EST (RFC 7030), so devices with their own EST client work too: the name and
token go as HTTP Basic credentials. With globalsign/est's `estclient`:

```
estclient enroll -server ca.internal:8443 -explicit ca.crt \
    -user sensor-7 -pass ezm_... -key sensor.key -cn sensor-7 -out sensor.pem
```

Devices built on libest cannot do TLS 1.3: generate the nginx config with `--ca-min-tls 1.2`, and turn off
their proof-of-possession option (this CA cannot check it). Details: [EST in the CA service](service.md#est-rfc-7030).
