#!/usr/bin/env bash
# Run this from inside data/raw_apks/ — it does everything else automatically.

ADB=$(command -v adb)
if [ -z "$ADB" ]; then
  echo "adb not found in PATH. Run 'which adb' manually and fix PATH first."
  exit 1
fi
echo "Using adb: $ADB"

# --- Build device folder name from model + serial ---
MODEL=$("$ADB" shell getprop ro.product.model | tr -d '\r' | tr ' ' '_')
SERIAL=$("$ADB" get-serialno | cut -c1-8)
DEVICE_ID="${MODEL}_${SERIAL}"

echo "Device: $DEVICE_ID"
mkdir -p "$DEVICE_ID"

LOG_FILE="extract_errors.log"   # stays in raw_apks/, shared across all devices

# --- Get full package list first, so we know the total count ---
mapfile -t PACKAGES < <("$ADB" shell pm list packages -s --user 0 < /dev/null | sed 's/package://' | tr -d '\r')
TOTAL=${#PACKAGES[@]}
echo "Found $TOTAL system packages on $DEVICE_ID"
echo "-----------------------------------------"

COUNT=0
FAILED=0

for pkg in "${PACKAGES[@]}"; do
  COUNT=$((COUNT+1))
  echo "[$COUNT/$TOTAL] $pkg"

  pkg_dir="$DEVICE_ID/$pkg"
  mkdir -p "$pkg_dir"

  paths=$("$ADB" shell pm path --user 0 "$pkg" < /dev/null \
  | sed 's/package://' | tr -d '\r')

  i=0
  pkg_failed=0

  while IFS= read -r path; do
      [ -z "$path" ] && continue

      original_name=$(basename "$path")

      if ! "$ADB" pull "$path" "$pkg_dir/$original_name" \
          < /dev/null > /dev/null 2>>"$LOG_FILE.tmp"; then
          pkg_failed=1
      fi

      i=$((i+1))
  done <<< "$paths"

  # also treat "0 paths returned at all" as a failure (path lookup itself failed)
  if [ -z "$paths" ]; then
    pkg_failed=1
  fi

  if [ "$pkg_failed" -eq 1 ]; then
    echo "  -> FAILED, logging"
    echo "$DEVICE_ID : $pkg" >> "$LOG_FILE"
    FAILED=$((FAILED+1))
    rm -rf "$pkg_dir"   # don't keep empty/partial folders for failed packages
  fi
done

rm -f "$LOG_FILE.tmp"

echo "-----------------------------------------"
echo "Done: $((TOTAL-FAILED))/$TOTAL pulled successfully for $DEVICE_ID"
echo "$FAILED failed — see $LOG_FILE"