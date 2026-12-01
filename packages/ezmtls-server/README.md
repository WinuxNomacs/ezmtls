# ezmtls-server

Receive mutual TLS connections directly in Python, for when nothing such as nginx can sit in front of
your application. Part of the ezmtls family.

**Documentation: https://winuxnomacs.github.io/ezmtls/**

```
pip install ezmtls-server
```

Use it on a trusted network or behind a firewall. When you can put nginx in front of your app, prefer that
(`ezcerts nginx` generates the configuration).

Today it offers `ezmtls-server echo`, a raw TLS test server that greets each client with its verified
identity and echoes lines back:

```
ezmtls-server echo --cert fullchain.pem --key key.pem --ca ca.crt --crl crl-bundle.pem
```

HTTPS and raw TLS handlers for your own code are coming in the 1.0 release.

Certificates come from [ezcerts](https://pypi.org/project/ezcerts/) (or any CA); clients connect with
[ezmtls](https://pypi.org/project/ezmtls/).

Python 3.12 or later, on Linux, macOS and Windows. MIT licence.
