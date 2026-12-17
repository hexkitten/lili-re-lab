#!/bin/bash
# bubblewrap sandbox: no network, read-only root, only /workspace/vmprotect-target/traces writable, timeout
mkdir -p /workspace/vmprotect-target/traces
exec timeout ${SBX_TIMEOUT:-300} bwrap --ro-bind / / --dev /dev --proc /proc --tmpfs /tmp --bind /workspace/vmprotect-target/traces /workspace/vmprotect-target/traces --unshare-all --die-with-parent --new-session "$@"
