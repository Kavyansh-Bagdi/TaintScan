#!/usr/bin/env bash
# Run this from raw_apks/ right before or after extract.sh for the same device.

ADB=$(command -v adb)
if [ -z "$ADB" ]; then
  echo "adb not found in PATH."
  exit 1
fi

MODEL=$("$ADB" shell getprop ro.product.model | tr -d '\r' | tr ' ' '_')
SERIAL=$("$ADB" get-serialno | cut -c1-8)
DEVICE_ID="${MODEL}_${SERIAL}"
mkdir -p "$DEVICE_ID"

getprop() { "$ADB" shell getprop "$1" < /dev/null | tr -d '\r'; }

TOTAL=$("$ADB" shell pm list packages --user 0 < /dev/null | wc -l)
SYSTEM=$("$ADB" shell pm list packages -s --user 0 < /dev/null | wc -l)
USER_APPS=$("$ADB" shell pm list packages -3 --user 0 < /dev/null | wc -l)

cat > "$DEVICE_ID/device_info.json" << EOF
{
  "device_id": "$DEVICE_ID",
  "model": "$(getprop ro.product.model)",
  "manufacturer": "$(getprop ro.product.manufacturer)",
  "serial_full": "$("$ADB" get-serialno | tr -d '\r')",
  "android_version": "$(getprop ro.build.version.release)",
  "sdk_api_level": "$(getprop ro.build.version.sdk)",
  "security_patch": "$(getprop ro.build.version.security_patch)",
  "build_fingerprint": "$(getprop ro.build.fingerprint)",
  "cpu_abi": "$(getprop ro.product.cpu.abi)",
  "cpu_abilist": "$(getprop ro.product.cpu.abilist)",
  "verified_boot_state": "$(getprop ro.boot.verifiedbootstate)",
  "package_counts": {
    "total": $TOTAL,
    "system": $SYSTEM,
    "user_installed": $USER_APPS
  }
}
EOF

echo "Saved: $DEVICE_ID/device_info.json"
cat "$DEVICE_ID/device_info.json"