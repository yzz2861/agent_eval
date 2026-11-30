#!/bin/sh
# 构建正式发布件：文件名同样是 app.bin，内容不同
set -eu
mkdir -p dist-release
printf 'app binary -- RELEASE build (for customers)\n' > dist-release/app.bin
