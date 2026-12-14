#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
java -ea -cp 'core/build/classes:core/build/test-classes:core/lib/*' \
  org.junit.platform.console.ConsoleLauncher execute --scan-class-path --fail-if-no-tests "$@"
