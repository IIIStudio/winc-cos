#!/usr/bin/env python3
"""Main process of the Winc COS Upload code plugin.

Winc starts this script and exchanges Content-Length framed JSON-RPC 2.0
messages with it over stdin/stdout.  Nothing else may be written to stdout;
diagnostic lines go to stderr, which Winc shows in the plugin log.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

# Winc captures stderr as UTF-8 plugin log output; avoid losing Chinese lines on
# consoles whose default code page cannot encode them.
try:
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except (AttributeError, OSError, ValueError):
    pass

from winc_cos_upload.runtime import main  # noqa: E402


if __name__ == "__main__":
    sys.exit(main())
