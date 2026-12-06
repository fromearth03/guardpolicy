#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../core"
mkdir -p build/generated build/classes
antlr=lib/antlr-4.13.2-complete.jar
java -jar "$antlr" -visitor -no-listener -o build/generated grammar/GuardPolicy.g4
find src build/generated -name '*.java' -print0 | xargs -0 javac -encoding UTF-8 -cp 'lib/*' -d build/classes
