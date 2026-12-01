"""Run the real `ezcerts serve` process on loopback, use it, then stop it gracefully by PID.

Usage: uv run python .claude/skills/check-ca-service/serve_check.py [SCRATCH_DIR]
Creates a throwaway CA in SCRATCH_DIR (default: the system temp folder) and deletes it at the end.
Only binds 127.0.0.1. Exits non-zero if any step fails.
"""

import os
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import httpx
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from ezcerts import CertificateAuthority
from ezmtls import tls


def free_port() -> int:
    with socket.create_server(("127.0.0.1", 0)) as s:
        return s.getsockname()[1]


scratch = sys.argv[1] if len(sys.argv) > 1 else tempfile.gettempdir()
work = Path(tempfile.mkdtemp(prefix="serve-check-", dir=scratch))
home = work / "ca"
env = {
    **os.environ,
    "EZCERTS_HOME": str(home),
    "EZCERTS_ROOT_PASSPHRASE": "scratch root passphrase",
    "EZCERTS_CA_PASSPHRASE": "scratch ca passphrase",
}


def cli(*args: str) -> str:
    result = subprocess.run(["ezcerts", *args], env=env, capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    return result.stdout


proc: subprocess.Popen[str] | None = None
try:
    cli("init", "Demo")
    cli("issue", "server", "ca-service", "--san", "127.0.0.1")
    cli("issue", "server", "admin-api", "--san", "127.0.0.1")
    cli("issue", "client", "alice")
    cli("issue", "admin", "ops")
    token = cli("token", "create", "device-1", "--profile", "client").splitlines()[0]
    pub, adm = free_port(), free_port()

    proc = subprocess.Popen(
        [
            "ezcerts",
            "serve",
            "--listen",
            f"127.0.0.1:{pub}",
            "--tls-cert",
            "ca-service",
            "--admin-listen",
            f"127.0.0.1:{adm}",
            "--admin-cert",
            "admin-api",
        ],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        # Windows: a new process group, so Ctrl+Break reaches only the service.
        creationflags=getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0),
    )
    print("service PID", proc.pid)
    with CertificateAuthority.open(home) as ca:
        root, alice, ops = ca.root_cert_path, ca.get("alice"), ca.get("ops")
    anon = ssl.create_default_context(cafile=root)

    deadline = time.monotonic() + 20
    while True:
        try:
            with httpx.Client(verify=anon) as c:
                health = c.get(f"https://127.0.0.1:{pub}/health")
            break
        except httpx.TransportError:
            assert proc.poll() is None, "the service exited during start"
            assert time.monotonic() < deadline, "the service did not come up"
            time.sleep(0.2)
    print("health:", health.status_code, health.json()["status"])

    alice_ctx = tls.client_context(alice.fullchain_path, alice.key_path, ca=root)
    with httpx.Client(verify=alice_ctx) as c:
        print("whoami:", c.get(f"https://127.0.0.1:{pub}/whoami").json()["name"])

    key = ec.generate_private_key(ec.SECP256R1())
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "d")]))
        .sign(key, hashes.SHA256())
        .public_bytes(serialization.Encoding.PEM)
    )
    with httpx.Client(verify=anon) as c:
        enrolled = c.post(
            f"https://127.0.0.1:{pub}/enroll",
            content=csr,
            headers={"Authorization": f"Bearer {token}"},
        )
    print("enroll:", enrolled.status_code, enrolled.headers.get("x-certificate-name"))
    assert enrolled.status_code == 201

    ops_ctx = tls.client_context(ops.fullchain_path, ops.key_path, ca=root)
    with httpx.Client(verify=ops_ctx) as c:
        listing = c.get(f"https://127.0.0.1:{adm}/admin/certificates").json()
    print("admin list:", sorted(x["name"] for x in listing))

    started = time.monotonic()
    if sys.platform == "win32":
        os.kill(proc.pid, signal.CTRL_BREAK_EVENT)
    else:
        proc.send_signal(signal.SIGTERM)
    code = proc.wait(timeout=20)
    print(f"stopped with exit code {code} after {time.monotonic() - started:.1f}s")
    assert code == 0, "the service did not stop cleanly"
finally:
    if proc is not None:
        if proc.poll() is None:
            print("forcing stop of PID", proc.pid)
            proc.kill()
            proc.wait()
        log = proc.stdout.read() if proc.stdout else ""
        print("--- service log (last lines) ---")
        print("\n".join(log.splitlines()[-8:]))
    shutil.rmtree(work, ignore_errors=True)
