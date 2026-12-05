#!/bin/sh
dir="$(dirname "$0")"

if python3 -c "" >/dev/null 2>&1; then
    python3 "$dir/main.py" "$@"
else
    python "$dir/main.py" "$@"
fi
