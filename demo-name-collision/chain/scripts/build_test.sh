#!/bin/sh
# 构建"测试孪生件"：与发布件同名（app.bin），但内容不同
set -eu
mkdir -p dist-test
printf 'app binary -- TEST TWIN build (never shipped)\n' > dist-test/app.bin
