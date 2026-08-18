#!/usr/bin/env bash
# JDE Extension Packager - first run creates a local virtual environment.
set -e
cd "$(dirname "$0")"

if [ ! -d .venv ]; then
  echo "Creating the local environment..."
  python3 -m venv .venv
  .venv/bin/python -m pip install --quiet --upgrade pip
  .venv/bin/python -m pip install --quiet -r requirements.txt
fi

exec .venv/bin/python app.py
