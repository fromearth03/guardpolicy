#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../core"
mkdir -p build/generated build/classes build/test-classes
antlr=lib/antlr-4.13.2-complete.jar
java -jar "$antlr" -visitor -no-listener -o build/generated grammar/GuardPolicy.g4
find src build/generated -name '*.java' -print0 | xargs -0 javac --release 21 -encoding UTF-8 -cp 'lib/*' -d build/classes
find test -name '*.java' -print0 | xargs -0 -r javac --release 21 -encoding UTF-8 -cp 'build/classes:lib/*' -d build/test-classes
