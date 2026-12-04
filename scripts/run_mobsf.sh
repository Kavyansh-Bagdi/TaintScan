
#!/usr/bin/env bash

set -Eeuo pipefail

# ============================================================
# TaintScan - MobSF Static Analysis Runner
#
# Usage:
#   run_mobsf.sh DEVICE_KEY
#   run_mobsf.sh DEVICE_KEY --all
#   run_mobsf.sh DEVICE_KEY --apk APK_PATH
#
# Examples:
#   run_mobsf.sh SM-A346E_RZCWA2JW --all
#   run_mobsf.sh SM-A346E_RZCWA2JW --apk base.apk
#   run_mobsf.sh SM-A346E_RZCWA2JW --apk package/part_0.apk
#
# Environment:
#   MOBSF_URL=http://mobsf:8000
#   MOBSF_API_KEY=<your-api-key>
# ============================================================

# ------------------------------------------------------------
# Configuration
# ------------------------------------------------------------

DEVICE_KEY="${1:-}"
MODE="${2:---all}"
APK_SELECTOR="${3:-}"

PROJECT_ROOT="/workspace"

APK_DIR="$PROJECT_ROOT/data/raw_apks/$DEVICE_KEY"

RESULT_DIR="$PROJECT_ROOT/results/$DEVICE_KEY/mobsf"
REPORT_DIR="$RESULT_DIR/reports"
LOG_DIR="$RESULT_DIR/logs"

MOBSF_URL="${MOBSF_URL:-http://mobsf:8000}"
MOBSF_API_KEY="${MOBSF_API_KEY:-}"

MANIFEST="$RESULT_DIR/analysis_manifest.csv"

# ------------------------------------------------------------
# Counters
# ------------------------------------------------------------

SUCCESS=0
FAILED=0
SKIPPED=0
INVALID=0

INDEX=0

# ------------------------------------------------------------
# Utility functions
# ------------------------------------------------------------

log() {
    printf '[%s] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$*"
}

die() {
    echo "ERROR: $*" >&2
    exit 1
}

csv_quote() {
    local value="${1//\"/\"\"}"
    printf '"%s"' "$value"
}

get_sha256() {
    sha256sum "$1" | awk '{print $1}'
}

# ------------------------------------------------------------
# Manifest
# ------------------------------------------------------------

initialize_manifest() {
    mkdir -p "$RESULT_DIR"

    if [[ ! -f "$MANIFEST" ]]; then
        echo '"timestamp","device","apk_path","sha256","mobsf_hash","status","report","log","details"' \
            > "$MANIFEST"
    fi
}

record_manifest() {
    local apk_path="$1"
    local sha256="$2"
    local mobsf_hash="$3"
    local status="$4"
    local report="$5"
    local log_file="$6"
    local details="$7"

    {
        csv_quote "$(date -Is)"
        printf ','
        csv_quote "$DEVICE_KEY"
        printf ','
        csv_quote "$apk_path"
        printf ','
        csv_quote "$sha256"
        printf ','
        csv_quote "$mobsf_hash"
        printf ','
        csv_quote "$status"
        printf ','
        csv_quote "$report"
        printf ','
        csv_quote "$log_file"
        printf ','
        csv_quote "$details"
        printf '\n'
    } >> "$MANIFEST"
}

# ------------------------------------------------------------
# JSON validation
# ------------------------------------------------------------

validate_json() {
    local json_file="$1"

    python3 - "$json_file" <<'PY'
import json
import sys

try:
    with open(sys.argv[1], encoding="utf-8") as f:
        data = json.load(f)

    if not isinstance(data, dict):
        raise ValueError("Expected a JSON object")

    if "error" in data:
        raise ValueError(str(data["error"]))

    print("VALID")

except Exception as exc:
    print(f"JSON_ERROR: {exc}")
    sys.exit(1)
PY
}

# ------------------------------------------------------------
# API helper
# ------------------------------------------------------------

api_post() {
    local endpoint="$1"
    local output="$2"
    shift 2

    curl --silent --show-error --fail \
        --connect-timeout 15 \
        --retry 2 \
        --retry-delay 3 \
        -X POST \
        "$MOBSF_URL/api/v1/$endpoint" \
        -H "Authorization: $MOBSF_API_KEY" \
        "$@" \
        -o "$output"
}

# ------------------------------------------------------------
# APK validation
# ------------------------------------------------------------

is_valid_apk() {
    unzip -tqq "$1" >/dev/null 2>&1
}

# ------------------------------------------------------------
# Input validation
# ------------------------------------------------------------

[[ -n "$DEVICE_KEY" ]] ||
    die "Usage: $0 DEVICE_KEY [--all | --apk APK_PATH]"

[[ "$DEVICE_KEY" =~ ^[a-zA-Z0-9_-]+$ ]] ||
    die "Invalid device key."

[[ -d "$APK_DIR" ]] ||
    die "Device APK directory not found: $APK_DIR"

[[ "$MODE" == "--all" || "$MODE" == "--apk" ]] ||
    die "Invalid mode. Use --all or --apk."

if [[ "$MODE" == "--apk" && -z "$APK_SELECTOR" ]]; then
    die "Specify an APK path after --apk."
fi

[[ -n "$MOBSF_API_KEY" ]] ||
    die "MOBSF_API_KEY is not set. Configure it in Docker Compose."

for COMMAND in curl python3 unzip sha256sum realpath; do
    command -v "$COMMAND" >/dev/null 2>&1 ||
        die "Required command not found: $COMMAND"
done

# ------------------------------------------------------------
# Check MobSF availability
# ------------------------------------------------------------

log "Checking MobSF availability: $MOBSF_URL"

if ! curl --silent --show-error --fail \
    --connect-timeout 10 \
    "$MOBSF_URL/" >/dev/null; then

    die "Cannot connect to MobSF at $MOBSF_URL"
fi

# ------------------------------------------------------------
# Create directories
# ------------------------------------------------------------

mkdir -p "$REPORT_DIR" "$LOG_DIR"

initialize_manifest

# ------------------------------------------------------------
# Discover APKs
# ------------------------------------------------------------

APK_FILES=()

if [[ "$MODE" == "--all" ]]; then

    mapfile -d '' APK_FILES < <(
        find "$APK_DIR" -type f -iname '*.apk' -print0 |
            sort -z
    )

else

    SELECTED_APK="$APK_SELECTOR"

    if [[ "$SELECTED_APK" != /* ]]; then
        SELECTED_APK="$APK_DIR/$SELECTED_APK"
    fi

    [[ -f "$SELECTED_APK" ]] ||
        die "APK not found: $SELECTED_APK"

    [[ "${SELECTED_APK,,}" == *.apk ]] ||
        die "Selected file is not an APK."

    APK_REAL="$(realpath "$SELECTED_APK")"
    APK_ROOT_REAL="$(realpath "$APK_DIR")"

    case "$APK_REAL" in
        "$APK_ROOT_REAL"/*) ;;
        *) die "APK must be inside $APK_DIR" ;;
    esac

    APK_FILES+=("$APK_REAL")
fi

TOTAL="${#APK_FILES[@]}"

(( TOTAL > 0 )) || {
    log "No APK files found."
    exit 0
}

# ------------------------------------------------------------
# Analysis information
# ------------------------------------------------------------

echo
echo "============================================================"
echo "                 TaintScan - MobSF"
echo "============================================================"
echo "Device       : $DEVICE_KEY"
echo "Mode         : $MODE"
echo "APK directory: $APK_DIR"
echo "MobSF URL    : $MOBSF_URL"
echo "Reports      : $REPORT_DIR"
echo "Logs         : $LOG_DIR"
echo "Total APKs   : $TOTAL"
echo "============================================================"

# ------------------------------------------------------------
# Run analysis
# ------------------------------------------------------------

for APK in "${APK_FILES[@]}"; do

    INDEX=$((INDEX + 1))

    RELATIVE_PATH="${APK#"$APK_DIR"/}"

    RELATIVE_BASE="${RELATIVE_PATH%.*}"

    REPORT="$REPORT_DIR/$RELATIVE_BASE.json"
    LOG_FILE="$LOG_DIR/$RELATIVE_BASE.log"

    HASH_FILE="$REPORT.sha256"
    MOBSF_HASH_FILE="$REPORT.mobsf_hash"

    mkdir -p "$(dirname "$REPORT")"
    mkdir -p "$(dirname "$LOG_FILE")"

    echo
    echo "------------------------------------------------------------"
    echo "[$INDEX/$TOTAL] $RELATIVE_PATH"
    echo "------------------------------------------------------------"

    # --------------------------------------------------------
    # Validate ZIP integrity
    # --------------------------------------------------------

    if ! is_valid_apk "$APK"; then

        echo "INVALID: APK ZIP integrity check failed."

        INVALID=$((INVALID + 1))

        record_manifest \
            "$RELATIVE_PATH" "-" "-" \
            "INVALID_APK" "$REPORT" "$LOG_FILE" \
            "ZIP integrity check failed"

        continue
    fi

    APK_HASH="$(get_sha256 "$APK")"

    # --------------------------------------------------------
    # Resume existing analysis
    # --------------------------------------------------------

    if [[ -s "$REPORT" && -f "$HASH_FILE" &&
          -f "$MOBSF_HASH_FILE" ]]; then

        STORED_HASH="$(cat "$HASH_FILE")"

        if [[ "$STORED_HASH" == "$APK_HASH" ]] &&
            validate_json "$REPORT" >/dev/null 2>&1; then

            MOBSF_HASH="$(cat "$MOBSF_HASH_FILE")"

            echo "SKIPPED: Existing valid report found."

            SKIPPED=$((SKIPPED + 1))

            record_manifest \
                "$RELATIVE_PATH" "$APK_HASH" "$MOBSF_HASH" \
                "SKIPPED_EXISTING_VALID" "$REPORT" "$LOG_FILE" \
                "Valid report with matching APK SHA256"

            continue
        fi
    fi

    # --------------------------------------------------------
    # Preserve previous report
    # --------------------------------------------------------

    if [[ -e "$REPORT" ]]; then

        BACKUP="$REPORT.stale.$(date +%Y%m%d_%H%M%S)"

        mv "$REPORT" "$BACKUP"

        for SIDE_FILE in "$HASH_FILE" "$MOBSF_HASH_FILE"; do
            [[ ! -f "$SIDE_FILE" ]] ||
                mv "$SIDE_FILE" "$BACKUP.$(basename "$SIDE_FILE")"
        done
    fi

    # --------------------------------------------------------
    # Temporary files
    # --------------------------------------------------------

    TMP_DIR="$(mktemp -d "$RESULT_DIR/.mobsf.XXXXXX")"

    cleanup() {
        rm -rf "$TMP_DIR"
    }

    trap cleanup EXIT

    UPLOAD_RESPONSE="$TMP_DIR/upload.json"
    SCAN_RESPONSE="$TMP_DIR/scan.json"
    REPORT_RESPONSE="$TMP_DIR/report.json"

    echo "SHA256 : $APK_HASH"
    echo "Uploading APK to MobSF..."

    {
        echo "APK: $RELATIVE_PATH"
        echo "SHA256: $APK_HASH"
        echo "MobSF URL: $MOBSF_URL"
        echo
    } > "$LOG_FILE"

    # --------------------------------------------------------
    # Upload APK
    # --------------------------------------------------------

    if ! curl --silent --show-error --fail \
        --connect-timeout 15 \
        --retry 2 \
        --retry-delay 3 \
        -X POST \
        "$MOBSF_URL/api/v1/upload" \
        -H "Authorization: $MOBSF_API_KEY" \
        -F "file=@$APK" \
        -o "$UPLOAD_RESPONSE" 2>>"$LOG_FILE"; then

        echo "FAILED: MobSF upload failed."

        cat "$UPLOAD_RESPONSE" 2>/dev/null >> "$LOG_FILE" || true

        FAILED=$((FAILED + 1))

        record_manifest \
            "$RELATIVE_PATH" "$APK_HASH" "-" \
            "FAILED_UPLOAD" "$REPORT" "$LOG_FILE" \
            "MobSF upload request failed"

        cleanup
        trap - EXIT
        continue
    fi

    MOBSF_HASH="$(
        python3 - "$UPLOAD_RESPONSE" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as f:
    data = json.load(f)

if "error" in data:
    raise SystemExit(str(data["error"]))

value = data.get("hash")

if not value:
    raise SystemExit("Upload response did not contain a hash")

print(value)
PY
    )" || {
        echo "FAILED: Could not extract MobSF hash."
        cat "$UPLOAD_RESPONSE" >> "$LOG_FILE"

        FAILED=$((FAILED + 1))

        record_manifest \
            "$RELATIVE_PATH" "$APK_HASH" "-" \
            "FAILED_UPLOAD_RESPONSE" "$REPORT" "$LOG_FILE" \
            "Invalid upload response"

        cleanup
        trap - EXIT
        continue
    }

    echo "MobSF hash: $MOBSF_HASH"
    echo "Starting static analysis..."

    # --------------------------------------------------------
    # Trigger MobSF scan
    # --------------------------------------------------------

    if ! api_post scan "$SCAN_RESPONSE" \
        --data-urlencode "hash=$MOBSF_HASH" \
        --data-urlencode "re_scan=0"; then

        echo "FAILED: MobSF scan request failed."

        cat "$SCAN_RESPONSE" 2>/dev/null >> "$LOG_FILE" || true

        FAILED=$((FAILED + 1))

        record_manifest \
            "$RELATIVE_PATH" "$APK_HASH" "$MOBSF_HASH" \
            "FAILED_SCAN" "$REPORT" "$LOG_FILE" \
            "MobSF scan request failed"

        cleanup
        trap - EXIT
        continue
    fi

    # --------------------------------------------------------
    # Retrieve JSON report
    # --------------------------------------------------------

    echo "Retrieving JSON report..."

    if ! api_post report_json "$REPORT_RESPONSE" \
        --data-urlencode "hash=$MOBSF_HASH"; then

        echo "FAILED: Could not retrieve MobSF report."

        cat "$REPORT_RESPONSE" 2>/dev/null >> "$LOG_FILE" || true

        FAILED=$((FAILED + 1))

        record_manifest \
            "$RELATIVE_PATH" "$APK_HASH" "$MOBSF_HASH" \
            "FAILED_REPORT" "$REPORT" "$LOG_FILE" \
            "MobSF JSON report request failed"

        cleanup
        trap - EXIT
        continue
    fi

    # --------------------------------------------------------
    # Validate report
    # --------------------------------------------------------

    if ! validate_json "$REPORT_RESPONSE" >/dev/null 2>&1; then

        echo "FAILED: Invalid JSON report."

        cat "$REPORT_RESPONSE" >> "$LOG_FILE"

        FAILED=$((FAILED + 1))

        record_manifest \
            "$RELATIVE_PATH" "$APK_HASH" "$MOBSF_HASH" \
            "FAILED_INVALID_REPORT" "$REPORT" "$LOG_FILE" \
            "MobSF returned invalid JSON or an API error"

        cleanup
        trap - EXIT
        continue
    fi

    # --------------------------------------------------------
    # Save final report and metadata
    # --------------------------------------------------------

    mv "$REPORT_RESPONSE" "$REPORT"

    printf '%s\n' "$APK_HASH" > "$HASH_FILE"
    printf '%s\n' "$MOBSF_HASH" > "$MOBSF_HASH_FILE"

    echo "SUCCESS: $REPORT"

    SUCCESS=$((SUCCESS + 1))

    record_manifest \
        "$RELATIVE_PATH" "$APK_HASH" "$MOBSF_HASH" \
        "SUCCESS" "$REPORT" "$LOG_FILE" \
        "MobSF static analysis completed"

    cleanup
    trap - EXIT

done

# ------------------------------------------------------------
# Final summary
# ------------------------------------------------------------

echo
echo "============================================================"
echo "                  MobSF Analysis Summary"
echo "============================================================"

printf "%-25s %s\n" "Device:" "$DEVICE_KEY"
printf "%-25s %s\n" "Total APKs:" "$TOTAL"
printf "%-25s %s\n" "Successful:" "$SUCCESS"
printf "%-25s %s\n" "Failed:" "$FAILED"
printf "%-25s %s\n" "Skipped:" "$SKIPPED"
printf "%-25s %s\n" "Invalid APK:" "$INVALID"

echo
echo "Reports  : $REPORT_DIR"
echo "Logs     : $LOG_DIR"
echo "Manifest : $MANIFEST"

echo "============================================================"

if (( FAILED > 0 || INVALID > 0 )); then
    exit 1
fi

exit 0
