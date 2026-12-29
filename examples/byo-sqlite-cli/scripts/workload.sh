#!/bin/sh
set -eu
APP="/mnt/tools/bin/app"

"$APP" init
for i in 1 2 3 4; do
  rid="item_${i}"
  val="val_${i}_committed"
  echo "NEMESIS_MARKER put_${i}"
  "$APP" put "$rid" "$val"
  echo "NEMESIS_RECEIPT ${rid} ${val}"
done
