#!/bin/sh
echo x >>/run/wg-attempts
test "$(wc -l </run/wg-attempts)" -gt 1
