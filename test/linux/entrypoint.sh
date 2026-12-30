#!/bin/sh
set -eu
ssh-keygen -q -A
exec /usr/sbin/sshd -D -e
