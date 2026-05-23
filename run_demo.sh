#!/usr/bin/env bash
set -e

# Simple numbered menu for demo targets
options=(
  "Run vulnerable demo (demo-vulnerable)"
  "Run patched demo (demo-patched)"
  "Run high-threshold demo (demo-high)"
  "Run interactive demo (interactive-demo)"
)

while true; do
  echo "Select a demo to run:";
  select opt in "${options[@]}" "Quit"; do
    case $REPLY in
      1) ./scanner.py nginx:1.14;;
      2) ./scanner.py nginx:alpine;;
      3) ./scanner.py nginx:alpine --threshold HIGH;;
      4) make interactive-demo;;
      $((${#options[@]}+1))) echo "Goodbye!"; exit 0;;
      *) echo "Invalid choice"; continue;;
    esac
    break
  done
done
