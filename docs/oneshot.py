# /// script
# requires-python = ">=3.12"
# dependencies = ["ezcerts>=1.1", "ezmtls>=1.0", "ezmtls-server>=1.0"]
# ///
"""Mutual TLS in one shot: a CA behind nginx, a server, and a client that renews itself.

    uv run oneshot.py

What it does, in the order it prints it:

1. Checks that Docker is running: nginx and the CA service run in it.
2. Creates your CA, and certificates for the two servers (the CA service and the "pong" server).
3. Starts the CA service behind nginx.
4. Registers the client: it trades a one-time token for a certificate, and renews it from then on.
5. Starts the server and the client, which exchange "ping" and "pong" until Ctrl+C.

Everything goes in the folder ezmtls-oneshot, and nothing is reachable from other computers. The CA
keeps running after Ctrl+C; run this again to use it again.

The parts to copy into your own programs are the server and the client, below.
"""

import argparse
import datetime as dt
import getpass
import os
import random
import secrets
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

from cryptography import x509

from ezcerts import CertificateAuthority
from ezcerts.deploy import Deployment, write_deployment
from ezcerts.errors import NameInUseError
from ezmtls.errors import EzmtlsError
from ezmtls.est import ESTClient
from ezmtls.renew import Renewer
from ezmtls.tls import client_context
from ezmtls_server import Connection, TLSServer

FOLDER = Path("ezmtls-oneshot").resolve()
CA = FOLDER / "ca"
ROOT_CERT = CA / "public" / "ca.crt"  # what clients and servers trust
CLIENT_PEM = FOLDER / "ping-client.pem"
COMPOSE = FOLDER / "deploy" / "compose"
CA_PASSPHRASE = COMPOSE / "secrets" / "ca_passphrase"


def step(number: int, text: str) -> None:
    print(f"\n[{number}/5] {text}", flush=True)


def done(text: str) -> None:
    print(f"      {text}", flush=True)


# ----- the server: prints what clients send, answers "pong" --------------------------------------


def make_server() -> TLSServer:
    """A server that only accepts clients with a certificate from this CA."""
    cert = CA / "issued" / "pong-server"
    made = TLSServer(
        cert / "fullchain.pem",
        cert / "key.pem",
        ca=ROOT_CERT,
        crl=CA / "public" / "crl-bundle.pem",  # revoked clients are refused within seconds
    )

    @made.handler
    async def handle(conn: Connection) -> None:
        while line := await conn.readline():
            print(f"server | {line.decode().strip()}   (from {conn.peer.name})", flush=True)
            await conn.write(b"pong\n")

    return made


# ----- the client: registers itself once, keeps its certificate renewed, sends "ping" ------------


def register(est: ESTClient, name: str, token: str) -> None:
    """Get a first certificate with a one-time token. The key is made here and never leaves."""
    est.enroll(name, token).save(CLIENT_PEM)
    done(f"registered itself as {name}, with a one-time token")
    est.reenroll(CLIENT_PEM).save(CLIENT_PEM)  # not due yet: only to show that renewing works
    done("renewed its certificate")


def ping_forever(port: int) -> None:
    """Connect with the client's certificate, send "ping" and print the answer, every 5 seconds."""
    while True:
        try:
            # A new context each time, so the certificate in use is always the current one.
            tls = client_context(CLIENT_PEM, ca=ROOT_CERT)
            with (
                socket.create_connection(("127.0.0.1", port), timeout=10) as raw,
                tls.wrap_socket(raw, server_hostname="127.0.0.1") as conn,
            ):
                conn.sendall(b"ping\n")
                answer = conn.makefile().readline().strip()
            print(f"client | {answer or 'no answer: is the certificate revoked?'}", flush=True)
        except (OSError, EzmtlsError) as exc:
            print(f"client | could not reach the server: {exc}", flush=True)
        time.sleep(5)


# ----- the CA: created on the first run, behind nginx in Docker ----------------------------------


def docker_compose(*args: str, quiet: bool = False) -> str:
    result = subprocess.run(
        ["docker", "compose", *args],
        cwd=COMPOSE if COMPOSE.is_dir() else None,
        stdout=subprocess.PIPE if quiet else None,
        stderr=subprocess.DEVNULL if quiet else None,
        text=True,
        check=True,
    )
    return result.stdout or ""


def require_docker() -> None:
    try:
        docker_compose("ls", quiet=True)
    except (OSError, subprocess.CalledProcessError):
        sys.exit(
            "This needs Docker, installed and running: the CA and nginx run in it.\n"
            "Install it from https://docs.docker.com/get-started/get-docker/ and start it, then run"
            " this again."
        )


def root_passphrase(file: Path | None) -> str:
    """From `file` if it exists, otherwise typed. The root key is needed about once a year."""
    if file is not None and file.is_file():
        return file.read_text().strip()
    if not sys.stdin.isatty():
        sys.exit("Give the root key's passphrase in a file: --root-passphrase-file PATH")
    print("Choose a passphrase for the CA's root key (16 characters or more), and store it safely.")
    while True:
        typed = getpass.getpass("Root passphrase: ")
        if len(typed) < 16:
            print("That is shorter than 16 characters.")
        elif getpass.getpass("Again: ") != typed:
            print("They differ.")
        else:
            return typed


def free_port(preferred: int) -> int:
    for port in (preferred, 0):
        with socket.socket() as s:
            try:
                s.bind(("127.0.0.1", port))
                return int(s.getsockname()[1])
            except OSError:
                continue
    raise OSError("no free port")


def client_is_registered() -> bool:
    try:
        cert = x509.load_pem_x509_certificates(CLIENT_PEM.read_bytes())[0]
    except (OSError, ValueError, IndexError):
        return False
    return cert.not_valid_after_utc > dt.datetime.now(dt.UTC)


def prepare_ca(root_file: Path | None) -> tuple[str, str] | None:
    """Create the CA, or bring it up to date. Returns a name and a one-time token when the client
    has to register."""
    if CA.exists():
        done(f"using the CA in {CA}")
    else:
        # Two keys, each with its own passphrase: the root key (you choose it) and the CA key,
        # which signs the certificates (generated here, for the CA service to read).
        root = root_passphrase(root_file)
        CA_PASSPHRASE.parent.mkdir(parents=True, exist_ok=True)
        with open(os.open(CA_PASSPHRASE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
            f.write(secrets.token_urlsafe(32))  # the CA service reads it from here
        CertificateAuthority.init(
            CA, "ezmtls one-shot", root_passphrase=root, ca_passphrase=CA_PASSPHRASE.read_text()
        ).close()
        done(f"created the CA in {CA}")
    # Certificates for the two servers, renewed when they have less than 45 days left.
    soon = dt.datetime.now(dt.UTC) + dt.timedelta(days=45)
    with CertificateAuthority.open(CA, ca_passphrase=CA_PASSPHRASE.read_text()) as ca:
        have = {cert.name: cert for cert in ca.list()}
        due = [n for n in ("ca-service", "pong-server") if n not in have or have[n].expired(soon)]
        registered = client_is_registered()
        if (COMPOSE / "compose.yaml").exists() and (due or not registered):
            docker_compose("stop", "ca-service", quiet=True)  # one program changes the CA at a time
        for name in due:
            if name in have:
                ca.renew(name)
                done(f"renewed the server certificate {name}")
            else:
                ca.issue_server(name, ["127.0.0.1", "localhost"])
                done(f"issued the server certificate {name}")
        if not (COMPOSE / "compose.yaml").exists():
            write_compose(ca)
            done(f"wrote the Docker setup in {COMPOSE}")
        if registered:
            return None
        # The token lets one client register, once, under this name.
        name = "ping-client"
        try:
            return name, ca.create_token(name, "client", days=10)
        except NameInUseError:  # registered before, but its certificate is gone or has expired
            name = f"ping-client-{secrets.token_hex(3)}"
            return name, ca.create_token(name, "client", days=10)


def write_compose(ca: CertificateAuthority) -> None:
    """Write the Docker Compose project that runs nginx and the CA service."""
    deployment = Deployment(
        ca_service_cert="ca-service",
        ca_server_name="127.0.0.1",
        host_ca_port=free_port(8443),
        subnet=f"10.89.{random.randrange(1, 250)}.0/29",  # noqa: S311 (avoids clashing networks)
    )
    write_deployment(ca, deployment, FOLDER / "deploy", host=False, systemd=False)
    settings = [f"COMPOSE_PROJECT_NAME=ezmtls-oneshot-{secrets.token_hex(3)}"]
    if sys.platform != "win32":  # the CA service runs as you, so that it can read the CA folder
        settings += [f"EZMTLS_UID={os.getuid()}", f"EZMTLS_GID={os.getgid()}"]
    (COMPOSE / ".env").write_text("\n".join(settings) + "\n")


def connect_to_ca() -> ESTClient:
    """Wait until the CA answers. EST is the standard protocol clients register and renew with."""
    port = docker_compose("port", "nginx", "8443", quiet=True).strip().rsplit(":", 1)[1]
    est = ESTClient(f"https://127.0.0.1:{port}", ca=ROOT_CERT)
    deadline = time.monotonic() + 60
    while True:
        try:
            est.cacerts()
            return est
        except (OSError, EzmtlsError):
            if time.monotonic() > deadline:
                raise
            time.sleep(0.3)


# ----- putting it together -----------------------------------------------------------------------


def main() -> None:
    parser = argparse.ArgumentParser(description="Mutual TLS in one shot.")
    parser.add_argument(
        "--root-passphrase-file",
        type=Path,
        help="read the root key's passphrase from this file instead of asking",
    )
    args = parser.parse_args()

    step(1, "Checking that Docker is running")
    require_docker()

    step(2, "Preparing your CA")
    to_register = prepare_ca(args.root_passphrase_file)

    step(3, "Starting the CA behind nginx (the first time, Docker downloads about 75 MB)")
    docker_compose("up", "--detach", "--build")
    est = connect_to_ca()
    done(f"the CA is running at https://127.0.0.1:{est.port}")

    step(4, "Preparing the client")
    if to_register is None:
        done("it already has a certificate")
    else:
        register(est, *to_register)
    renewer = Renewer(est, CLIENT_PEM)  # renews in the background, before the certificate expires
    renewer.start()

    step(5, "Starting the server and the client (Ctrl+C stops them)")
    pong = make_server()

    def ping_when_listening() -> None:
        while pong.port is None:
            time.sleep(0.05)
        ping_forever(pong.port)

    threading.Thread(target=ping_when_listening, daemon=True).start()
    pong.run("127.0.0.1:0")  # until Ctrl+C
    print(
        f"\nStopped. The CA keeps running in Docker. To stop it too, run this in {COMPOSE}:\n"
        "    docker compose down"
    )


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit("Stopped.")
    except EzmtlsError as exc:
        sys.exit(f"error: {exc}")
    except subprocess.CalledProcessError:
        sys.exit("error: Docker could not start the CA: its message is above.")
