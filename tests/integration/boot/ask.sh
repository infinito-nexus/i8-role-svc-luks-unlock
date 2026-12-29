#!/bin/bash
set -u
exec 3<>"/dev/tcp/${1/://}"
printf 'GET /adv HTTP/1.1\r\n\r\n' >&3
IFS= read -r <&3 && echo answered
