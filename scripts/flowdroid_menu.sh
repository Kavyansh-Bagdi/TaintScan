
#!/usr/bin/env bash

set -Eeuo pipefail

# ============================================================
# TaintScan - FlowDroid Analysis Runner
#
# Usage:
#   run_flowdroid.sh DEVICE_KEY
#   run_flowdroid.sh DEVICE_KEY --all
#   run_flowdroid.sh DEVICE_KEY --apk APK_PATH
#
# Examples:
#   run_flowdroid.sh SM-A346E_RZCWA2JW --all
#   run_flowdroid.sh SM-A346E_RZCWA2JW --apk base.apk
#   run_flowdroid.sh SM-A346E_RZCWA2JW --apk package/base.apk
#
# Environment overrides:
#   FLOWDROID_HEAP=8g
#   ANDROID_HOME=/opt/android-sdk
#   FLOWDROID_PLATFORM=android-36
# ============================================================

# ------------------------------------------------------------
# Configuration
# ------------------------------------------------------------

DEVICE_KEY="${1:-}"
MODE="${2:---all}"
APK_SELECTOR="${3:-}"

PROJECT_ROOT="/workspace"

APK_DIR="$PROJECT_ROOT/data/raw_apks/$DEVICE_KEY"
RESULT_DIR="$PROJECT_ROOT/results/$DEVICE_KEY"
LOG_DIR="$RESULT_DIR/logs"

FLOWDROID_ROOT="/workspace/tools/FlowDroid-2.15.1"

FLOWDROID_JAR="${FLOWDROID_JAR:-$FLOWDROID_ROOT/soot-infoflow-cmd/target/soot-infoflow-cmd-jar-with-dependencies.jar}"

SOURCES_SINKS="${SOURCES_SINKS:-$FLOWDROID_ROOT/soot-infoflow-android/SourcesAndSinks.txt}"

ANDROID_HOME="${ANDROID_HOME:-/opt/android-sdk}"
ANDROID_PLATFORM="${FLOWDROID_PLATFORM:-android-36}"

PLATFORMS_DIR="$ANDROID_HOME/platforms"
ANDROID_JAR="$PLATFORMS_DIR/$ANDROID_PLATFORM/android.jar"

JAVA_HEAP="${FLOWDROID_HEAP:-8g}"

MANIFEST="$RESULT_DIR/analysis_manifest.csv"

# ------------------------------------------------------------
# Counters
# ------------------------------------------------------------

SUCCESS=0
FAILED=0
SKIPPED=0
NO_DEX=0
INVALID=0
RESOURCE_ERRORS=0

INDEX=0
CURRENT_TMP=""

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

# ------------------------------------------------------------
# XML validation
# ------------------------------------------------------------

validate_xml() {
    local xml_file="$1"

    python3 - "$xml_file" <<'PY'
import sys
import xml.etree.ElementTree as ET

path = sys.argv[1]

try:
    root = ET.parse(path).getroot()
except Exception as exc:
    print(f"XML_PARSE_ERROR: {exc}")
    sys.exit(1)

if root.tag != "DataFlowResults":
    print(f"UNEXPECTED_ROOT: {root.tag}")
    sys.exit(1)

state = root.attrib.get("TerminationState")

if state != "Success":
    print(f"UNSUCCESSFUL_TERMINATION: {state}")
    sys.exit(1)

print("VALID")
PY
}

# ------------------------------------------------------------
# Manifest
# ------------------------------------------------------------

initialize_manifest() {
    mkdir -p "$RESULT_DIR"

    if [[ ! -f "$MANIFEST" ]]; then
        echo '"timestamp","device","apk_path","sha256","status","result","log","details"' \
            > "$MANIFEST"
    fi
}

record_manifest() {
    local apk_path="$1"
    local hash="$2"
    local status="$3"
    local result="$4"
    local log_file="$5"
    local details="$6"

    {
        csv_quote "$(date -Is)"
        printf ','
        csv_quote "$DEVICE_KEY"
        printf ','
        csv_quote "$apk_path"
        printf ','
        csv_quote "$hash"
        printf ','
        csv_quote "$status"
        printf ','
        csv_quote "$result"
        printf ','
        csv_quote "$log_file"
        printf ','
        csv_quote "$details"
        printf '\n'
    } >> "$MANIFEST"
}

# ------------------------------------------------------------
# APK validation
# ------------------------------------------------------------

is_valid_zip() {
    unzip -tqq "$1" >/dev/null 2>&1
}

has_dex() {
    unzip -Z1 "$1" 2>/dev/null |
        grep -Eq '^classes([0-9]+)?\.dex$'
}

get_sha256() {
    sha256sum "$1" | awk '{print $1}'
}

# ------------------------------------------------------------
# Failure classification
# ------------------------------------------------------------

classify_failure() {
    local log_file="$1"

    if grep -Eqi \
        'ARSCFileParser|File format violation in type table' \
        "$log_file"; then

        echo "FAILED_RESOURCE_PARSER"

    elif grep -Eqi \
        'Invalid class source type|No classes found' \
        "$log_file"; then

        echo "FAILED_CLASS_SOURCE"

    elif grep -Eqi \
        'OutOfMemoryError|Java heap space' \
        "$log_file"; then

        echo "FAILED_OUT_OF_MEMORY"

    elif grep -Eqi \
        'java\.nio\.channels\.ClosedChannelException' \
        "$log_file"; then

        echo "FAILED_CLOSED_CHANNEL"
    
    else
        echo "FAILED_ANALYSIS"
    fi
}

# ------------------------------------------------------------
# Input validation
# ------------------------------------------------------------

if [[ -z "$DEVICE_KEY" ]]; then
    die "Usage: $0 <DEVICE_KEY> [--all | --apk <filename/path>]"
fi

if [[ ! "$DEVICE_KEY" =~ ^[a-zA-Z0-9_-]+$ ]]; then
    die "Invalid device key."
fi

if [[ ! -d "$APK_DIR" ]]; then
    die "Device APK directory not found: $APK_DIR"
fi

if [[ "$MODE" != "--all" && "$MODE" != "--apk" ]]; then
    die "Invalid mode. Use --all or --apk."
fi

if [[ "$MODE" == "--apk" && -z "$APK_SELECTOR" ]]; then
    die "Specify an APK filename or path after --apk."
fi

for REQUIRED in \
    "$FLOWDROID_JAR" \
    "$SOURCES_SINKS" \
    "$ANDROID_JAR"; do

    [[ -f "$REQUIRED" ]] ||
        die "Required file not found: $REQUIRED"

done

for COMMAND in java python3 unzip sha256sum realpath; do
    command -v "$COMMAND" >/dev/null 2>&1 ||
        die "Required command not found: $COMMAND"
done

mkdir -p "$RESULT_DIR" "$LOG_DIR"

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

    # Resolve paths and prevent access outside this device directory.
    APK_REAL="$(realpath "$SELECTED_APK")"
    APK_ROOT_REAL="$(realpath "$APK_DIR")"

    case "$APK_REAL" in
        "$APK_ROOT_REAL"/*) ;;
        *) die "APK must be inside $APK_DIR" ;;
    esac

    APK_FILES+=("$APK_REAL")
fi

TOTAL="${#APK_FILES[@]}"

if (( TOTAL == 0 )); then
    log "No APK files found."
    exit 0
fi

# ------------------------------------------------------------
# Analysis information
# ------------------------------------------------------------

echo
echo "============================================================"
echo "                 TaintScan - FlowDroid"
echo "============================================================"
echo "Device          : $DEVICE_KEY"
echo "Mode            : $MODE"
echo "APK directory   : $APK_DIR"
echo "Results         : $RESULT_DIR"
echo "Logs            : $LOG_DIR"
echo "FlowDroid       : $FLOWDROID_ROOT"
echo "Android platform: $ANDROID_PLATFORM"
echo "Android JAR     : $ANDROID_JAR"
echo "Java heap       : $JAVA_HEAP"
echo "Total APKs      : $TOTAL"
echo "============================================================"
echo

# ------------------------------------------------------------
# Run analysis
# ------------------------------------------------------------

for APK in "${APK_FILES[@]}"; do

    INDEX=$((INDEX + 1))

    RELATIVE_PATH="${APK#"$APK_DIR"/}"

    # Preserve directory structure to prevent filename collisions.
    RELATIVE_BASE="${RELATIVE_PATH%.*}"

    OUTPUT_XML="$RESULT_DIR/$RELATIVE_BASE.xml"
    OUTPUT_LOG="$LOG_DIR/$RELATIVE_BASE.log"
    HASH_FILE="$OUTPUT_XML.sha256"

    mkdir -p "$(dirname "$OUTPUT_XML")"
    mkdir -p "$(dirname "$OUTPUT_LOG")"

    echo
    echo "------------------------------------------------------------"
    echo "[$INDEX/$TOTAL] $RELATIVE_PATH"
    echo "------------------------------------------------------------"

    # --------------------------------------------------------
    # Validate ZIP integrity
    # --------------------------------------------------------

    if ! is_valid_zip "$APK"; then

        echo "INVALID: APK ZIP integrity check failed."

        INVALID=$((INVALID + 1))

        record_manifest \
            "$RELATIVE_PATH" "-" \
            "INVALID_APK" "$OUTPUT_XML" "$OUTPUT_LOG" \
            "ZIP integrity check failed"

        continue
    fi

    # --------------------------------------------------------
    # Check DEX presence
    # --------------------------------------------------------

    if ! has_dex "$APK"; then

        echo "SKIPPED: No classes.dex found."

        NO_DEX=$((NO_DEX + 1))
        SKIPPED=$((SKIPPED + 1))

        record_manifest \
            "$RELATIVE_PATH" "-" \
            "SKIPPED_NO_DEX" "$OUTPUT_XML" "$OUTPUT_LOG" \
            "No root-level DEX file found"

        continue
    fi

    # --------------------------------------------------------
    # Calculate APK hash
    # --------------------------------------------------------

    APK_HASH="$(get_sha256 "$APK")"

    # --------------------------------------------------------
    # Resume only if result is valid and input hash matches
    # --------------------------------------------------------

    if [[ -s "$OUTPUT_XML" && -f "$HASH_FILE" ]]; then

        STORED_HASH="$(cat "$HASH_FILE")"

        if [[ "$STORED_HASH" == "$APK_HASH" ]] &&
            validate_xml "$OUTPUT_XML" >/dev/null 2>&1; then

            echo "SKIPPED: Valid result already exists."

            SKIPPED=$((SKIPPED + 1))

            record_manifest \
                "$RELATIVE_PATH" "$APK_HASH" \
                "SKIPPED_EXISTING_VALID" "$OUTPUT_XML" "$OUTPUT_LOG" \
                "Valid result with matching APK hash"

            continue
        fi
    fi

    # Preserve old or invalid output before rerunning.
    if [[ -e "$OUTPUT_XML" ]]; then

        BACKUP="$OUTPUT_XML.stale.$(date +%Y%m%d_%H%M%S)"

        mv "$OUTPUT_XML" "$BACKUP"

        [[ ! -f "$HASH_FILE" ]] ||
            mv "$HASH_FILE" "$BACKUP.sha256"

        echo "Previous result preserved as: $BACKUP"
    fi

    # --------------------------------------------------------
    # Temporary XML output
    # --------------------------------------------------------

    CURRENT_TMP="$OUTPUT_XML.tmp.$$"

    rm -f "$CURRENT_TMP"

    echo "SHA256 : $APK_HASH"
    echo "Output : $OUTPUT_XML"
    echo "Log    : $OUTPUT_LOG"
    echo

    # --------------------------------------------------------
    # Execute FlowDroid
    # --------------------------------------------------------

    if java "-Xmx$JAVA_HEAP" \
        -jar "$FLOWDROID_JAR" \
        --apkfile "$APK" \
        --platformsdir "$PLATFORMS_DIR" \
        --sourcessinksfile "$SOURCES_SINKS" \
        --outputfile "$CURRENT_TMP" \
        --pathreconstructionmode FAST \
        --logsourcesandsinks \
        > "$OUTPUT_LOG" 2>&1
    then

        # ----------------------------------------------------
        # Validate generated XML
        # ----------------------------------------------------

        if [[ -s "$CURRENT_TMP" ]] &&
            validate_xml "$CURRENT_TMP" >/dev/null 2>&1; then

            mv "$CURRENT_TMP" "$OUTPUT_XML"

            printf '%s\n' "$APK_HASH" > "$HASH_FILE"

            echo "SUCCESS: $OUTPUT_XML"

            SUCCESS=$((SUCCESS + 1))

            record_manifest \
                "$RELATIVE_PATH" "$APK_HASH" \
                "SUCCESS" "$OUTPUT_XML" "$OUTPUT_LOG" \
                "FlowDroid completed successfully"

        else

            echo "FAILED: Invalid or unsuccessful XML output."

            VALIDATION_MESSAGE="Missing, malformed, or unsuccessful XML"

            if [[ -s "$CURRENT_TMP" ]]; then
                VALIDATION_MESSAGE="$(validate_xml "$CURRENT_TMP" 2>&1 || true)"
                mv "$CURRENT_TMP" "$OUTPUT_XML.failed"
            fi

            FAILED=$((FAILED + 1))

            record_manifest \
                "$RELATIVE_PATH" "$APK_HASH" \
                "FAILED_INVALID_XML" "$OUTPUT_XML.failed" "$OUTPUT_LOG" \
                "$VALIDATION_MESSAGE"

        fi

    else

        FAILURE_STATUS="$(classify_failure "$OUTPUT_LOG")"

        echo "FAILED: $FAILURE_STATUS"
        echo "Log: $OUTPUT_LOG"

        if [[ -s "$CURRENT_TMP" ]]; then
            mv "$CURRENT_TMP" "$OUTPUT_XML.failed"
        else
            rm -f "$CURRENT_TMP"
        fi

        FAILED=$((FAILED + 1))

        if [[ "$FAILURE_STATUS" == "FAILED_RESOURCE_PARSER" ]]; then
            RESOURCE_ERRORS=$((RESOURCE_ERRORS + 1))
        fi

        record_manifest \
            "$RELATIVE_PATH" "$APK_HASH" \
            "$FAILURE_STATUS" "$OUTPUT_XML.failed" "$OUTPUT_LOG" \
            "See FlowDroid log for details"

    fi

    CURRENT_TMP=""

done

# ------------------------------------------------------------
# Final summary
# ------------------------------------------------------------

echo
echo "============================================================"
echo "              FlowDroid Analysis Summary"
echo "============================================================"

printf "%-25s %s\n" "Device:" "$DEVICE_KEY"
printf "%-25s %s\n" "Total APKs:" "$TOTAL"
printf "%-25s %s\n" "Successful:" "$SUCCESS"
printf "%-25s %s\n" "Failed:" "$FAILED"
printf "%-25s %s\n" "Skipped:" "$SKIPPED"
printf "%-25s %s\n" "No DEX:" "$NO_DEX"
printf "%-25s %s\n" "Invalid APK:" "$INVALID"
printf "%-25s %s\n" "Resource parser errors:" "$RESOURCE_ERRORS"

echo
echo "Results  : $RESULT_DIR"
echo "Logs     : $LOG_DIR"
echo "Manifest : $MANIFEST"

echo "============================================================"

if (( FAILED > 0 || INVALID > 0 )); then
    exit 1
fi

exit 0
