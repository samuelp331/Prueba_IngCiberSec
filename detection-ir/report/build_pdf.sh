#!/usr/bin/env bash
# Regenerate report/IR_REPORT.pdf from IR_REPORT.md.
# Requires: pandoc + a Chrome/Chromium binary (headless print-to-pdf).
set -euo pipefail
cd "$(dirname "$0")/.."

CHROME="${CHROME:-$(command -v google-chrome || command -v chromium || command -v chromium-browser)}"

pandoc IR_REPORT.md -f gfm -t html5 --standalone --embed-resources \
  -V pagetitle="Informe IR - Breach FleetSec" -c report/pdf.css -o report/ir_report.html

"$CHROME" --headless=new --no-sandbox --disable-gpu --no-pdf-header-footer \
  --user-data-dir="$(mktemp -d)" \
  --print-to-pdf="report/IR_REPORT.pdf" "file://$PWD/report/ir_report.html"

echo "Generated: $(ls -la report/IR_REPORT.pdf)"
