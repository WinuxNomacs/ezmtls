# Install

Three packages, each for one role. All need Python 3.12 or later and depend only on
[cryptography](https://cryptography.io) and [click](https://click.palletsprojects.com) (plus each other).

| Package | Install it on | Gives you |
|---|---|---|
| `ezcerts` | The CA host | The CA and the `ezcerts` command; the extra `server` adds the CA service (Starlette and uvicorn) |
| `ezmtls` | Every client and app | Client and server SSL contexts, peer identities, `ezmtls connect` |
| `ezmtls-server` | Apps receiving mTLS directly | `HTTPSServer` and `TLSServer` for your own handlers, and `ezmtls-server echo` |

=== "pip"

    ```
    pip install ezcerts                # the CA
    pip install "ezcerts[server]"      # the CA with the CA service
    pip install ezmtls                 # clients and app code
    pip install ezmtls-server          # receiving mTLS directly
    ```

=== "uv"

    ```
    uv add ezmtls                      # as a dependency of your project
    uv tool install ezcerts            # only the ezcerts command
    uv tool install "ezcerts[server]"  # with the CA service
    ```

ezcerts installs ezmtls too. The `server` extra is only needed for `ezcerts serve` (the CA service); the
CA itself and `nginx` work without it.

Check it works:

```
ezcerts --version
ezmtls --help
```

## Platforms

All three are pure Python and run on Linux, macOS and Windows. On Windows, key files inherit the folder's
permissions instead of being made owner-only: make the CA folder private first, as shown in
[Securing files on Windows](security.md#securing-files-on-windows).
