# Install

ezmtls needs Python 3.12 or later. Its only dependencies are
[cryptography](https://cryptography.io) and [click](https://click.palletsprojects.com).

=== "pip"

    ```
    pip install ezmtls
    pip install "ezmtls[server]"     # with the CA service (Starlette and uvicorn)
    ```

=== "uv"

    ```
    uv add ezmtls                    # as a dependency of your project
    uv add "ezmtls[server]"
    uv tool install ezmtls           # only the ezmtls command
    ```

The `server` extra is only needed for `ezmtls serve` (the CA service). The CA, the client and server
helpers, `connect`, `echo` and `nginx` work without it.

Check it works:

```
ezmtls --version
ezmtls --help
```

## Platforms

ezmtls is pure Python and runs on Linux, macOS and Windows. On Windows, key files inherit the folder's
permissions instead of being made owner-only: keep the CA folder somewhere only you can read.
