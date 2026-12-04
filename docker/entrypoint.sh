#!/bin/bash
set -e

# Usage:
#   docker run ... taint-pipeline dedup
#   docker run ... taint-pipeline flowdroid
#   docker run ... taint-pipeline amandroid
#   docker run ... taint-pipeline aggregate
#   docker run ... taint-pipeline bash        (interactive debugging)

STAGE="${1:-bash}"
shift || true

case "$STAGE" in
  dedup)
    python3 /workspace/scripts/dedup_apks.py "$@"
    ;;
  mobsf)
    shift
    exec /workspace/scripts/run_mobsf.sh "$@"
    ;;
  flowdroid)
    bash /workspace/scripts/run_flowdroid.sh "$@"
    ;;
  amandroid)
    bash /workspace/scripts/run_amandroid.sh "$@"
    ;;
  aggregate)
    python3 /workspace/scripts/aggregate_results.py "$@"
    ;;
  bash)
    exec /bin/bash
    ;;
  *)
    echo "Unknown stage: $STAGE"
    echo "Valid stages: dedup | flowdroid | amandroid | aggregate | bash"
    exit 1
    ;;
esac