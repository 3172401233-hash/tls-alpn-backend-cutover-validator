#!/usr/bin/env python3
"""Root compatibility entry point for the TLS ALPN cutover validator."""

from tls_alpn_backend_cutover_validator.acceptance import main


if __name__ == "__main__":
    raise SystemExit(main())
