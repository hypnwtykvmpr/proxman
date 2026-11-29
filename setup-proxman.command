#!/bin/sh
exec "${PROXMAN_PYTHON:-python3}" "$(dirname "$0")/scripts/setup.py" "$@"
