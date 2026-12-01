"""Pieces shared by the command-line interfaces of ezmtls, ezcerts and ezmtls-server.

Private to the ezmtls family: the sibling packages import these.
"""

import ipaddress
import os
from collections.abc import Callable, Sequence
from typing import Any

import click

from ezmtls.errors import EzmtlsError, PassphraseRequiredError

KEY_ENV = "EZMTLS_KEY_PASSPHRASE"


class Group(click.Group):
    """Turns the library's errors into a one-line message and exit code 1."""

    def invoke(self, ctx: click.Context) -> Any:
        try:
            return super().invoke(ctx)
        except EzmtlsError as exc:
            raise click.ClickException(str(exc)) from exc
        except OSError as exc:
            # A file that cannot be read or written: say which and why, not a traceback.
            where = f"{exc.filename}: " if exc.filename else ""
            raise click.ClickException(f"{where}{exc.strerror or exc}") from exc


class SectionedGroup(Group):
    """Top-level help that lists the commands under headings, in the order they are used."""

    sections: Sequence[tuple[str, Sequence[str]]] = ()

    def format_commands(self, ctx: click.Context, formatter: click.HelpFormatter) -> None:
        column = max(len(n) for n in self.commands)
        width = formatter.width - 6 - column
        listed: set[str] = set()
        for title, names in self.sections:
            rows = [(n.ljust(column), self.commands[n].get_short_help_str(width)) for n in names]
            listed.update(names)
            with formatter.section(title):
                formatter.write_dl(rows)
        if missing := set(self.commands) - listed:
            raise RuntimeError(f"commands missing from the help sections: {sorted(missing)}")


def passphrase(env: str, prompt: str, *, confirm: bool = False) -> str:
    value = os.environ.get(env)
    if value:
        return value
    answer: str = click.prompt(
        f"{prompt} (or set {env})", hide_input=True, confirmation_prompt=confirm
    )
    return answer


def with_key_passphrase[T](load: Callable[[str | None], T], prompt: str) -> T:
    """Load a key with EZMTLS_KEY_PASSPHRASE when set, prompting when the key needs one.

    The variable means "the passphrase for keys that need one": a key that turns out not to be
    encrypted is loaded without it instead of failing.
    """
    from_env = os.environ.get(KEY_ENV) or None
    try:
        return load(from_env)
    except PassphraseRequiredError:
        return load(passphrase(KEY_ENV, prompt))
    except EzmtlsError as exc:
        if from_env is None:
            raise
        try:
            return load(None)  # an unencrypted key, refused only because a passphrase was given
        except PassphraseRequiredError:
            raise exc from None  # it is encrypted: the passphrase was simply wrong


def address(value: str, what: str) -> tuple[str, int]:
    """An IP address and a port (0-65535), checked before anything else happens."""
    host, sep, port = value.rpartition(":")
    host = host.removeprefix("[").removesuffix("]")
    valid = sep and port.isascii() and port.isdigit() and 0 <= int(port) <= 65535
    try:
        ipaddress.ip_address(host)
    except ValueError:
        valid = False
    if not valid:
        raise click.BadParameter(
            f"use HOST:PORT with an IP address and a port 0-65535, not {value!r}", param_hint=what
        )
    return host, int(port)
