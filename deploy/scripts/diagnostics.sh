#!/usr/bin/env bash
set -euo pipefail

if [[ -x /usr/bin/insiedr-diagnostics ]]; then
    /usr/bin/insiedr-diagnostics
else
    echo "ERROR: /usr/bin/insiedr-diagnostics not found." >&2
    exit 1
fi
