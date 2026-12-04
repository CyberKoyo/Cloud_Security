#!/usr/bin/env bash
# Build IOC-Inquest as a Lambda layer: python/ packages for Linux x86_64 + Python 3.12, whatever this machine is.
# Usage: scripts/build_layer.sh [path-to-IOC-Inquest]   -> build/ioc-layer.zip
set -euo pipefail

SRC="${1:-$HOME/Documents/Github/IOC-Inquest}"
cd "$(dirname "$0")/.."
rm -rf build/wheels build/layer build/ioc-layer.zip

# A wheel first: --only-binary can't build the project from source. No `static` extra (YARA is painful in Lambda).
uv build --wheel --out-dir build/wheels "$SRC"
# .pyc for 3.12: /opt is read-only in Lambda, so without them every cold start recompiles every module.
uv pip install --target build/layer/python --python 3.12 --compile-bytecode \
  --python-platform x86_64-manylinux2014 --python-version 3.12 \
  --only-binary :all: build/wheels/ioc_inquest-*.whl
(cd build/layer && zip -qr ../ioc-layer.zip python)

size=$(stat -c %s build/ioc-layer.zip)
echo "build/ioc-layer.zip: $(( size / 1024 / 1024 )) MB"
(( size < 50 * 1024 * 1024 )) || { echo "layer is over Lambda's 50 MB direct-upload limit" >&2; exit 1; }
