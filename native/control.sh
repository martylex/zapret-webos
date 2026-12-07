#!/bin/sh
export PATH=/usr/sbin:/usr/bin:/sbin:/bin

# Prefer the interpreter used on the original webOS models.
if [ -x /usr/bin/python ]; then
    python=/usr/bin/python
elif [ -x /usr/bin/python3 ]; then
    python=/usr/bin/python3
else
    printf '%s\n' '{"returnValue":false,"errorText":"Python not found: expected /usr/bin/python or /usr/bin/python3"}'
    exit 1
fi

exec "$python" -B "$(dirname "$0")/control.py" "$@"
