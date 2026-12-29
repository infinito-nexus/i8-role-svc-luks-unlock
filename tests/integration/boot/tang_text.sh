#!/bin/bash
if [ ! -e /lab/answer ]; then
    exec /usr/libexec/tangd "$@"
fi
length=0
while IFS= read -r line && [ -n "${line%$'\r'}" ]; do
    if [[ "$line" =~ ^[Cc]ontent-[Ll]ength:\ ([0-9]+) ]]; then
        length="${BASH_REMATCH[1]}"
    fi
done
head --bytes="$length" >/dev/null
printf 'HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n'
cat /lab/answer
if [ -e /lab/stays-open ]; then
    exec sleep infinity
fi
