#!/bin/sh
set -eu

mkdir -p "$DATA_DIR"
chown node:node "$DATA_DIR"

for file in "$DATA_DIR"/server.sqlite*; do
  if [ -e "$file" ]; then
    chown node:node "$file"
  fi
done

exec su-exec node "$@"
