#!/bin/sh
# Regenerate the Python bindings from the vendored OpenShell protos.
set -eu
cd "$(dirname "$0")/.."
python -m grpc_tools.protoc -I snowline/proto \
  --python_out=snowline/_pb --grpc_python_out=snowline/_pb --pyi_out=snowline/_pb \
  snowline/proto/extension.proto snowline/proto/supervisor_middleware.proto
# protoc emits absolute imports; make them package-relative.
sed -i 's/^import extension_pb2 as/from . import extension_pb2 as/; s/^import supervisor_middleware_pb2 as/from . import supervisor_middleware_pb2 as/' snowline/_pb/*_pb2*.py
