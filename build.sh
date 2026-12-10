#!/bin/sh
# SPDX-FileCopyrightText: 2023 Tillitis AB <tillitis.se>
# SPDX-License-Identifier: BSD-2-Clause
set -eu

cd "$(dirname "$0")"
sdk=.deps/tkey-libs
revision=4b9af40e9ad08e24640ea589a5b1ec222ab8e7b0
if [ ! -e "$sdk" ]; then
    mkdir -p .deps
    git clone --depth=1 --branch castor-alpha-1 https://github.com/tillitis/tkey-libs.git "$sdk"
fi
if [ "$(git -C "$sdk" rev-parse HEAD)" != "$revision" ]; then
    printf '%s\n' "Unexpected tkey-libs revision in $sdk, expected $revision" >&2
    exit 1
fi

cc=${CC:-clang}
ar=${AR:-llvm-ar}
objcopy=${OBJCOPY:-llvm-objcopy}
make -C "$sdk" CC="$cc" AS="$cc" AR="$ar" libcrt0.a libcommon.a libmonocypher.a
make LIBDIR="$sdk" CC="$cc" OBJCOPY="$objcopy" "$@"
