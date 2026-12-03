"""docs/oneshot.py, the sample in "Getting started", run as its own process."""

import os
import queue
import signal
import subprocess
import sys
import threading
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Self

import pytest
from helpers import ROOT_PASS
from oneshot_driver import SCRIPT

REPO = Path(__file__).parent.parent
DRIVER = Path(__file__).parent / "oneshot_driver.py"


def test_without_docker_it_says_what_to_install(tmp_path: Path):
    env = {k: v for k, v in os.environ.items() if k.upper() != "PATH"} | {"PATH": str(tmp_path)}
    result = subprocess.run(  # noqa: S603
        [sys.executable, str(SCRIPT)],
        cwd=tmp_path,
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 1
    assert "needs Docker" in result.stderr and "docs.docker.com" in result.stderr
    assert not (tmp_path / "ezmtls-oneshot").exists()


class Run:
    """One run of the script, its output read line by line."""

    def __init__(self, folder: Path, wheels: Path, *options: str) -> None:
        flags = subprocess.CREATE_NEW_PROCESS_GROUP if sys.platform == "win32" else 0
        self.proc = subprocess.Popen(  # noqa: S603
            [sys.executable, "-u", str(DRIVER), str(wheels), *options],
            cwd=folder,
            stdin=subprocess.DEVNULL,  # nobody is there to type a passphrase
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            creationflags=flags,
        )
        self.lines: list[str] = []
        self._queue: queue.Queue[str | None] = queue.Queue()
        self._reader = threading.Thread(target=self._read, daemon=True)
        self._reader.start()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_: object) -> None:
        self.proc.kill()
        self.proc.wait(30)
        self._reader.join(30)
        if self.proc.stdout is not None:
            self.proc.stdout.close()

    def _read(self) -> None:
        assert self.proc.stdout is not None
        for line in self.proc.stdout:
            self._queue.put(line.rstrip())
        self._queue.put(None)

    def until(self, text: str, timeout: float = 240) -> None:
        """Read on until a line holds `text`."""
        deadline = time.monotonic() + timeout
        while True:
            try:
                line = self._queue.get(timeout=max(0.1, deadline - time.monotonic()))
            except queue.Empty:
                line = None
            if line is None:
                pytest.fail(f"no {text!r} in the output:\n" + "\n".join(self.lines[-40:]))
            self.lines.append(line)
            if text in line:
                return

    def stop(self) -> int:
        """Ctrl+C (Ctrl+Break on Windows)."""
        self.proc.send_signal(signal.CTRL_BREAK_EVENT if sys.platform == "win32" else signal.SIGINT)
        return self.proc.wait(30)


@pytest.fixture
def folder(tmp_path: Path) -> Iterator[Path]:
    where = tmp_path / "Jane Doe"  # a space in the path, as in many Windows user folders
    where.mkdir()
    try:
        yield where
    finally:
        compose = where / "ezmtls-oneshot" / "deploy" / "compose"
        if compose.is_dir():
            subprocess.run(
                ["docker", "compose", "down", "--volumes", "--rmi", "local"],  # noqa: S607
                cwd=compose,
                capture_output=True,
                check=False,
            )


@pytest.mark.docker
def test_one_command_sets_up_the_ca_and_a_client_that_registers_renews_and_pings(
    folder: Path, tmp_path: Path
):
    wheels = tmp_path / "wheels"
    subprocess.run(  # noqa: S603
        ["uv", "build", "--all-packages", "--wheel", "--out-dir", str(wheels)],  # noqa: S607
        cwd=REPO,
        capture_output=True,
        check=True,
    )
    passphrase = tmp_path / "root.txt"
    passphrase.write_text(ROOT_PASS + "\n")

    with Run(folder, wheels, "--root-passphrase-file", str(passphrase)) as first:
        first.until("registered itself as ping-client")
        first.until("renewed its certificate")
        first.until("server | ping")
        first.until("client | pong")
        assert first.stop() == 0

    with Run(folder, wheels) as again:  # nothing to ask, nothing to register
        again.until("client | pong")
        assert not any("registered" in line for line in again.lines)
        assert again.stop() == 0

    (folder / "ezmtls-oneshot" / "ping-client.pem").unlink()
    with Run(folder, wheels) as lost:  # the old name is taken, so it registers under a new one
        lost.until("registered itself as ping-client-")
        lost.until("client | pong")
        assert lost.stop() == 0
