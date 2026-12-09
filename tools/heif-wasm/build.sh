#!/usr/bin/env bash
# Builds the media worker's HEIC decoder (web/vendor/heif/heif.wasm and its
# loader heif.mjs) from pinned sources: libde265 (HEVC) and libheif, both
# LGPL-3.0, with the Emscripten SDK. Everything downloaded is checked
# against the SHA-256 below. The output is committed, so building the web
# app needs no Emscripten; rerun this after changing a pin or
# kerosene_heif.c, and commit what it writes.
#
#   tools/heif-wasm/build.sh            work dir: target/heif-wasm
#   HEIF_WORK=/some/dir tools/heif-wasm/build.sh
#
# Needs: bash, curl, tar, python3, make. CMake is fetched (pinned).
set -euo pipefail

EMSDK_VERSION=6.0.13
EMSDK_SHA=8c04da75eeceb015e766f4766b713bae0dbb9156ceaacf3cf353585b88656114
LIBDE265_VERSION=1.1.3
LIBDE265_SHA=554228bd17788c99a7e63b37ab5634722190e6e2bf60c1dcb01cef328e133905
LIBHEIF_VERSION=1.23.7
LIBHEIF_SHA=f7483e818503ea6224c8863e4a56ac02c7089021a98472c811c12aa19faf2475
CMAKE_VERSION=4.4.5
CMAKE_SHA=ed85135c5a5135b45e50423cb406dea04ca3338da0b8ef3c9ede963559680be0

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
work=${HEIF_WORK:-$root/target/heif-wasm}
out=$root/web/vendor/heif
jobs=${JOBS:-2}
mkdir -p "$work/dl" "$out"
cd "$work"

fetch() { # url sha file
  local f=dl/$3
  if [ ! -s "$f" ] || ! echo "$2  $f" | sha256sum -c --quiet - 2>/dev/null; then
    curl -fsSL -o "$f.part" "$1"
    echo "$2  $f.part" | sha256sum -c --quiet - || { echo "checksum mismatch: $1" >&2; exit 1; }
    mv "$f.part" "$f"
  fi
}
unpack() { # file dir
  [ -d "$2" ] || { mkdir -p "$2.tmp" && tar -xzf "dl/$1" -C "$2.tmp" --strip-components=1 && mv "$2.tmp" "$2"; }
}

fetch "https://github.com/Kitware/CMake/releases/download/v$CMAKE_VERSION/cmake-$CMAKE_VERSION-linux-x86_64.tar.gz" $CMAKE_SHA cmake.tar.gz
fetch "https://github.com/emscripten-core/emsdk/archive/refs/tags/$EMSDK_VERSION.tar.gz" $EMSDK_SHA emsdk.tar.gz
fetch "https://github.com/strukturag/libde265/releases/download/v$LIBDE265_VERSION/libde265-$LIBDE265_VERSION.tar.gz" $LIBDE265_SHA libde265.tar.gz
fetch "https://github.com/strukturag/libheif/releases/download/v$LIBHEIF_VERSION/libheif-$LIBHEIF_VERSION.tar.gz" $LIBHEIF_SHA libheif.tar.gz
unpack cmake.tar.gz cmake-$CMAKE_VERSION
unpack emsdk.tar.gz emsdk-$EMSDK_VERSION
unpack libde265.tar.gz libde265-$LIBDE265_VERSION
if [ ! -d libheif-$LIBHEIF_VERSION ]; then
  unpack libheif.tar.gz libheif-$LIBHEIF_VERSION
  # libheif turns off HEVC deblocking and SAO under Emscripten for speed,
  # which leaves block edges in the picture. Keep the standard decode.
  sed -i '/DE265_DECODER_PARAM_DISABLE_\(DEBLOCKING\|SAO\)/d' libheif-$LIBHEIF_VERSION/libheif/plugins/decoder_libde265.cc
fi
export PATH=$work/cmake-$CMAKE_VERSION/bin:$PATH

if [ ! -x emsdk-$EMSDK_VERSION/upstream/emscripten/emcc ]; then
  (cd emsdk-$EMSDK_VERSION && ./emsdk install $EMSDK_VERSION && ./emsdk activate $EMSDK_VERSION)
fi
# shellcheck disable=SC1091
EMSDK_QUIET=1 source emsdk-$EMSDK_VERSION/emsdk_env.sh

prefix=$work/prefix
flags='-O3'
emcmake cmake -S libde265-$LIBDE265_VERSION -B build-de265 -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_INSTALL_PREFIX="$prefix" -DCMAKE_C_FLAGS="$flags" -DCMAKE_CXX_FLAGS="$flags" \
  -DBUILD_SHARED_LIBS=OFF -DENABLE_SDL=OFF -DENABLE_SIMD=OFF -DENABLE_DECODER=OFF -DENABLE_ENCODER=OFF
cmake --build build-de265 -j "$jobs"
cmake --install build-de265

# The macro leaves out libheif's own JavaScript bindings (embind): the
# media worker calls kerosene_heif.c's three functions only.
heif_flags="$flags -D__EMSCRIPTEN_STANDALONE_WASM__=1"
emcmake cmake -S libheif-$LIBHEIF_VERSION -B build-heif -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_INSTALL_PREFIX="$prefix" -DCMAKE_C_FLAGS="$heif_flags" -DCMAKE_CXX_FLAGS="$heif_flags" \
  -DCMAKE_PREFIX_PATH="$prefix" -DCMAKE_FIND_ROOT_PATH="$prefix" \
  -DLIBDE265_INCLUDE_DIR="$prefix/include" -DLIBDE265_LIBRARY="$prefix/lib/libde265.a" \
  -DBUILD_SHARED_LIBS=OFF -DENABLE_PLUGIN_LOADING=OFF -DENABLE_MULTITHREADING_SUPPORT=OFF \
  -DWITH_LIBDE265=ON -DWITH_LIBDE265_PLUGIN=OFF \
  -DWITH_X265=OFF -DWITH_KVAZAAR=OFF -DWITH_UVG266=OFF -DWITH_VVDEC=OFF -DWITH_VVENC=OFF \
  -DWITH_X264=OFF -DWITH_OpenH264_DECODER=OFF -DWITH_DAV1D=OFF -DWITH_AOM_DECODER=OFF \
  -DWITH_AOM_ENCODER=OFF -DWITH_SvtEnc=OFF -DWITH_RAV1E=OFF -DWITH_JPEG_DECODER=OFF \
  -DWITH_JPEG_ENCODER=OFF -DWITH_OpenJPEG_ENCODER=OFF -DWITH_OpenJPEG_DECODER=OFF \
  -DWITH_FFMPEG_DECODER=OFF -DWITH_OPENJPH_ENCODER=OFF -DWITH_UNCOMPRESSED_CODEC=OFF \
  -DWITH_WEBCODECS=OFF -DWITH_LIBSHARPYUV=OFF -DWITH_HEADER_COMPRESSION=OFF \
  -DWITH_EXAMPLES=OFF -DWITH_GDK_PIXBUF=OFF -DBUILD_TESTING=OFF -DBUILD_DOCUMENTATION=OFF
cmake --build build-heif -j "$jobs"
cmake --install build-heif

# The loader is an ES module the media worker imports; it fetches nothing
# itself (the worker hands it hash-checked bytes through instantiateWasm),
# needs no eval, and has no file system.
emcc -c "$here/kerosene_heif.c" -I"$prefix/include" -O3 -flto=thin -o "$work/kerosene_heif.o"
em++ "$work/kerosene_heif.o" "$prefix/lib/libheif.a" "$prefix/lib/libde265.a" \
  -O3 -flto=thin -o "$work/heif.mjs" \
  -sMODULARIZE -sEXPORT_ES6 -sEXPORT_NAME=createHeif -sENVIRONMENT=worker \
  -sFILESYSTEM=0 -sDYNAMIC_EXECUTION=0 -sALLOW_MEMORY_GROWTH -sMAXIMUM_MEMORY=2gb -sSTACK_SIZE=1mb \
  -sINCOMING_MODULE_JS_API=instantiateWasm \
  -sEXPORTED_FUNCTIONS=_kh_decode,_kh_info,_kh_error,_malloc,_free \
  -sEXPORTED_RUNTIME_METHODS=HEAPU8,HEAP32,UTF8ToString

cp "$work/heif.mjs" "$work/heif.wasm" "$out/"
cp libheif-$LIBHEIF_VERSION/COPYING "$out/COPYING.libheif"
cp libde265-$LIBDE265_VERSION/COPYING "$out/COPYING.libde265"
cat >"$out/BUILD.txt" <<EOF
Built by tools/heif-wasm/build.sh. Do not edit by hand.

libheif $LIBHEIF_VERSION   (LGPL-3.0)  sha256 $LIBHEIF_SHA
libde265 $LIBDE265_VERSION  (LGPL-3.0)  sha256 $LIBDE265_SHA
emsdk $EMSDK_VERSION        sha256 $EMSDK_SHA
cmake $CMAKE_VERSION        sha256 $CMAKE_SHA

$(cd "$out" && sha256sum heif.wasm heif.mjs)
EOF
cat "$out/BUILD.txt"
