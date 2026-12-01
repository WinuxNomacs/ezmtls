"""Boot systemd in a throwaway container and run the generated ezcerts-ca.service for real.

Usage: uv run python .claude/skills/check-systemd-unit/systemd_check.py
Builds wheels of ezmtls and ezcerts from the working tree, installs them root-owned in
/opt/ezcerts inside a container based on the pinned python image (with systemd added), runs
inside.sh there, then removes the container by its ID. Nothing is published to the host. The
container is privileged (systemd needs cgroups).
"""

import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from ezcerts.deploy import PYTHON_IMAGE

HERE = Path(__file__).parent
REPO = HERE.parents[2]

work = Path(tempfile.mkdtemp(prefix="systemd-check-"))
container = ""
try:
    subprocess.run(
        ["uv", "build", "--all-packages", "--wheel", "--out-dir", str(work)],
        cwd=REPO,
        check=True,
        capture_output=True,
    )
    client = next(work.glob("ezmtls-1*.whl")).name
    certs = next(work.glob("ezcerts-*.whl")).name
    shutil.copy(HERE / "inside.sh", work / "inside.sh")
    (work / "Dockerfile").write_text(f"""FROM {PYTHON_IMAGE}
RUN apt-get update && apt-get install -y --no-install-recommends systemd systemd-sysv \
    && rm -rf /var/lib/apt/lists/*
COPY {client} {certs} /tmp/
RUN python -m venv /opt/ezcerts \
    && /opt/ezcerts/bin/pip install --no-cache-dir "/tmp/{client}" "/tmp/{certs}[server]" \
    && ln -s /opt/ezcerts/bin/ezcerts /usr/local/bin/ezcerts && useradd --system ezcerts
COPY inside.sh /root/inside.sh
STOPSIGNAL SIGRTMIN+3
CMD ["/lib/systemd/systemd"]
""")
    subprocess.run(
        ["docker", "build", "-q", "-t", "ezcerts-systemd-check", str(work)],
        check=True,
        capture_output=True,
    )
    container = subprocess.run(
        [
            "docker",
            "run",
            "-d",
            "--privileged",
            "--cgroupns=host",
            "-v",
            "/sys/fs/cgroup:/sys/fs/cgroup:rw",
            "--tmpfs",
            "/run",
            "--tmpfs",
            "/run/lock",
            "--network",
            "none",
            "ezcerts-systemd-check",
        ],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    subprocess.run(
        ["docker", "exec", container, "systemctl", "is-system-running", "--wait"],
        capture_output=True,
    )  # "degraded" is fine in a container
    result = subprocess.run(["docker", "exec", container, "bash", "/root/inside.sh"])
    if result.returncode != 0:
        subprocess.run(
            [
                "docker",
                "exec",
                container,
                "journalctl",
                "-u",
                "ezcerts-ca.service",
                "--no-pager",
                "-o",
                "cat",
            ]
        )
    sys.exit(result.returncode)
finally:
    if container:
        subprocess.run(["docker", "rm", "-f", container], capture_output=True)
    shutil.rmtree(work, ignore_errors=True)
