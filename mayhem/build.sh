#!/usr/bin/env bash
# mayhem/build.sh — build SDRangel's protocol-library fuzz harnesses and upstream's own tests (test.sh runs them).
#
# The harnessed libraries (modemdr, modemdab, modemdrm, modemmeshcore) are small, self-contained
# CMake libraries (modemdr/dab/drm have no Qt dependency; modemmeshcore needs only Qt5 Core). Their
# sources are compiled here directly, with $SANITIZER_FLAGS + SanCov, instead of configuring the whole
# SDRangel tree (which needs ~20 Qt modules and every SDR SDK). Optional FFTW/FAAD backends stay off,
# exactly as upstream builds them when those packages are absent (kissfft fallback, no AAC decode).
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS
cd "$SRC"

OUT="$SRC/mayhem/build"          # gitignored by upstream's `build*/`
mkdir -p "$OUT/fuzz" "$OUT/test" "$OUT/bin"   # bin/: the fuzz + -standalone binaries (mayhem/<target>/ holds seeds)

QT_CFLAGS="$(pkg-config --cflags Qt5Core) -fPIC"
QT_LIBS="$(pkg-config --libs Qt5Core)"
QTGUI_CFLAGS="$(pkg-config --cflags Qt5Gui)"        # radiosonde.cpp/coordinates.cpp use QVector3D/QMatrix (Qt Gui maths only)
QTGUI_LIBS="$(pkg-config --libs Qt5Gui)"
QTNET_CFLAGS="$(pkg-config --cflags Qt5Network)"    # httpserver: QTcpSocket
QTNET_LIBS="$(pkg-config --libs Qt5Network)"
QTPOS_CFLAGS="$(pkg-config --cflags Qt5Positioning)"  # waypoints.h (BGL reader): QGeoCoordinate
QTPOS_LIBS="$(pkg-config --libs Qt5Positioning)"
COMMON_DEFS="-Dsdrangel_STATIC -std=c++17 -I$SRC -I$SRC/exports -I$SRC/modemdr -I$SRC/modemdab -I$SRC/modemdrm -I$SRC/sdrbase -I$SRC/modemmeshcore -I$SRC/modemmeshtastic"

# SanCov on the project code too (not only the harness), so Mayhem sees its edges.
COV=""
[ -n "$SANITIZER_FLAGS" ] && COV="-fsanitize=fuzzer-no-link"
FUZZ_CFLAGS="-O1 $SANITIZER_FLAGS $COV $DEBUG_FLAGS"

# compile_lib <outdir> <name> <extra flags> <sources...>  → <outdir>/lib<name>.a
compile_lib() {
  local outdir="$1" name="$2" extra="$3"; shift 3
  local objdir="$outdir/obj-$name"; mkdir -p "$objdir"
  local objs=() src
  for src in "$@"; do objs+=("$objdir/$(basename "${src%.*}").o"); done
  for src in "$@"; do
    local o="$objdir/$(basename "${src%.*}").o"
    case "$src" in
      *.c) echo "$CC $extra -c $src -o $o" ;;
      *)   echo "$CXX $COMMON_DEFS $extra -c $src -o $o" ;;
    esac
  done | xargs -P "$MAYHEM_JOBS" -I{} sh -c '{}'
  rm -f "$outdir/lib$name.a"
  ar rcs "$outdir/lib$name.a" "${objs[@]}"
}

DR_SRCS=(modemdr/*.cpp)
DAB_SRCS=()
for f in modemdab/*.cpp; do DAB_SRCS+=("$f"); done
DRM_SRCS=(modemdrm/*.cpp)
MC_SRCS=(modemmeshcore/meshcorepacket.cpp modemmeshcore/meshcore_crypto.cpp modemmeshcore/meshcore_builders.cpp
         modemmeshcore/meshcore_command.cpp modemmeshcore/meshcore_decoder.cpp modemmeshcore/meshcore_identity.cpp
         modemmeshcore/monocypher.c modemmeshcore/monocypher-ed25519.c)

# 1) Sanitized + SanCov libraries.
compile_lib "$OUT/fuzz" modemdr  "$FUZZ_CFLAGS" "${DR_SRCS[@]}"
compile_lib "$OUT/fuzz" modemdab "$FUZZ_CFLAGS" "${DAB_SRCS[@]}"
compile_lib "$OUT/fuzz" modemdrm "$FUZZ_CFLAGS" "${DRM_SRCS[@]}"
compile_lib "$OUT/fuzz" modemmeshcore "$FUZZ_CFLAGS $QT_CFLAGS" "${MC_SRCS[@]}"
compile_lib "$OUT/fuzz" modemmeshtastic "$FUZZ_CFLAGS $QT_CFLAGS" modemmeshtastic/meshtasticpacket.cpp
# The over-the-air decoders of sdrbase/util that need only Qt Core (the rest of sdrbase needs ~10 Qt modules).
compile_lib "$OUT/fuzz" sdrbaseutil "$FUZZ_CFLAGS $QT_CFLAGS -I$SRC/sdrbase/util" sdrbase/util/ax25.cpp sdrbase/util/aprs.cpp sdrbase/util/ais.cpp sdrbase/util/units.cpp \
  sdrbase/util/droneid.cpp sdrbase/util/ieee_802_15_4.cpp sdrbase/util/crc.cpp
# DSC: the decoder marks weak symbols as erasures (-1) by design and DSCMessage::decode casts each symbol to
# its enum types (FormatSpecifier, ...), so UBSan's `enum` check (only that one) fires on nearly every message.
# It is relaxed on this one file; ASan and the rest of UBSan stay on and halting.
compile_lib "$OUT/fuzz" sdrbasedsc "$FUZZ_CFLAGS $QT_CFLAGS -I$SRC/sdrbase/util -fno-sanitize=enum" sdrbase/util/dsc.cpp
# RS41 radiosonde decoder: Qt Core + the Qt Gui vector/matrix classes (no windowing).
compile_lib "$OUT/fuzz" sdrbaseradiosonde "$FUZZ_CFLAGS $QT_CFLAGS $QTGUI_CFLAGS -I$SRC/sdrbase/util" sdrbase/util/radiosonde.cpp sdrbase/util/coordinates.cpp
# Paging decoders (POCSAG, GSC, FLEX) with the code they use; the TX/WAV/voice/page-format parts need swagger and are left out.
PG_SRCS=(modemradiopaging/radiopagingbch.cpp modemradiopaging/radiopagingpocsag.cpp modemradiopaging/radiopagingpocsagdecoder.cpp
         modemradiopaging/radiopaginggsc.cpp modemradiopaging/radiopaginggscdecoder.cpp modemradiopaging/radiopagingflex.cpp
         modemradiopaging/radiopagingflexdecoder.cpp modemradiopaging/radiopagingflexdecodermsg.cpp
         modemradiopaging/radiopagingcharset.cpp modemradiopaging/charsets/*.cpp)
compile_lib "$OUT/fuzz" modemradiopaging "$FUZZ_CFLAGS $QT_CFLAGS -I$SRC/modemradiopaging" "${PG_SRCS[@]}"
# Paging voice upload WAV reader + the sdrbase Interpolator it resamples with.
compile_lib "$OUT/fuzz" radiopagingwav "$FUZZ_CFLAGS $QT_CFLAGS -I$SRC/modemradiopaging" modemradiopaging/radiopagingwav.cpp sdrbase/dsp/interpolator.cpp
# Preset / feature set preset / configuration blobs over SimpleDeserializer (Qt Core only).
compile_lib "$OUT/fuzz" sdrbasesettings "$FUZZ_CFLAGS $QT_CFLAGS" sdrbase/settings/preset.cpp sdrbase/settings/featuresetpreset.cpp sdrbase/settings/configuration.cpp sdrbase/util/simpleserializer.cpp
# The embedded HTTP server's request parser (httpserver/, Qt Core + Network).
compile_lib "$OUT/fuzz" httpserver "$FUZZ_CFLAGS $QT_CFLAGS $QTNET_CFLAGS -I$SRC/httpserver" httpserver/httprequest.cpp httpserver/httpcookie.cpp httpserver/httpglobal.cpp

# Recording header readers (WavFileRecord, FileRecord: Qt Core + Boost CRC headers) with the sdrbase
# classes they derive from or post (FileRecordInterface, MessageQueue: moc'ed here).
MOC="$(pkg-config --variable=host_bins Qt5Core)/moc"
mkdir -p "$OUT/moc"
"$MOC" sdrbase/dsp/filerecordinterface.h -o "$OUT/moc/moc_filerecordinterface.cpp"
"$MOC" sdrbase/util/messagequeue.h -o "$OUT/moc/moc_messagequeue.cpp"
compile_lib "$OUT/fuzz" sdrbaserecord "$FUZZ_CFLAGS $QT_CFLAGS" sdrbase/dsp/wavfilerecord.cpp sdrbase/dsp/filerecord.cpp \
  sdrbase/dsp/filerecordinterface.cpp sdrbase/dsp/basebandsamplesink.cpp sdrbase/dsp/dspcommands.cpp sdrbase/util/message.cpp \
  sdrbase/util/messagequeue.cpp "$OUT/moc/moc_filerecordinterface.cpp" "$OUT/moc/moc_messagequeue.cpp"

# ACARS block parser + multi-block assembler. acarsmessage.cpp resolves airport codes through
# OurAirportsDB, which pulls in HttpDownloadManager (Qt Network): both are compiled (moc'ed) here.
"$MOC" sdrbase/util/httpdownloadmanager.h -o "$OUT/moc/moc_httpdownloadmanager.cpp"
"$MOC" sdrbase/util/ourairportsdb.h -o "$OUT/moc/moc_ourairportsdb.cpp"
compile_lib "$OUT/fuzz" sdrbaseacars "$FUZZ_CFLAGS $QT_CFLAGS $QTNET_CFLAGS -I$SRC/sdrbase/util" sdrbase/util/acarsmessage.cpp \
  sdrbase/util/acarsmultipartassembler.cpp sdrbase/util/ourairportsdb.cpp sdrbase/util/httpdownloadmanager.cpp sdrbase/util/csv.cpp \
  "$OUT/moc/moc_httpdownloadmanager.cpp" "$OUT/moc/moc_ourairportsdb.cpp"
# BGL scenery waypoint reader, with the Waypoints code it falls back on (readCSV): Qt Positioning
# (QGeoCoordinate), Qt Network (HttpDownloadManager) and Qt Gui's private QZipReader (qtbase5-private-dev).
"$MOC" sdrbase/util/waypoints.h -o "$OUT/moc/moc_waypoints.cpp"
QTGUI_PRIVATE="-I$(pkg-config --variable=includedir Qt5Gui)/QtGui/$(pkg-config --modversion Qt5Gui) -I$(pkg-config --variable=includedir Qt5Gui)/QtGui/$(pkg-config --modversion Qt5Gui)/QtGui -I$(pkg-config --variable=includedir Qt5Core)/QtCore/$(pkg-config --modversion Qt5Core) -I$(pkg-config --variable=includedir Qt5Core)/QtCore/$(pkg-config --modversion Qt5Core)/QtCore"
compile_lib "$OUT/fuzz" sdrbasebgl "$FUZZ_CFLAGS $QT_CFLAGS $QTGUI_CFLAGS $QTGUI_PRIVATE $QTNET_CFLAGS $QTPOS_CFLAGS -I$SRC/sdrbase/util" \
  sdrbase/util/bglwaypointreader.cpp sdrbase/util/waypoints.cpp sdrbase/util/units.cpp sdrbase/util/csv.cpp sdrbase/util/httpdownloadmanager.cpp \
  "$OUT/moc/moc_waypoints.cpp" "$OUT/moc/moc_httpdownloadmanager.cpp"

$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c "$SRC/mayhem/lsan_off.cc" -o "$OUT/fuzz/lsan_off.o"
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$OUT/fuzz/standalone_main.o"

# 2) Harnesses: libFuzzer binary + run-once standalone reproducer.
link_harness() {
  local name="$1" libs="$2" extra="${3:-}"
  local h="$SRC/mayhem/harnesses/$name.cc"
  $CXX $COMMON_DEFS $FUZZ_CFLAGS $extra -c "$h" -o "$OUT/fuzz/$name.o"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "$OUT/fuzz/$name.o" "$OUT/fuzz/lsan_off.o" $libs -o "$OUT/bin/$name"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS "$OUT/fuzz/$name.o" "$OUT/fuzz/standalone_main.o" "$OUT/fuzz/lsan_off.o" $libs -o "$OUT/bin/$name-standalone"
}
L="$OUT/fuzz"
link_harness fuzz_mot        "$L/libmodemdr.a"
link_harness fuzz_spi        "$L/libmodemdr.a"
link_harness fuzz_journaline "$L/libmodemdr.a"
link_harness fuzz_dab        "$L/libmodemdab.a $L/libmodemdr.a"
link_harness fuzz_drm        "$L/libmodemdrm.a $L/libmodemdr.a"
link_harness fuzz_meshcore   "$L/libmodemmeshcore.a $QT_LIBS" "$QT_CFLAGS"
link_harness fuzz_meshtastic "$L/libmodemmeshtastic.a $QT_LIBS" "$QT_CFLAGS -I$SRC/modemmeshtastic"
link_harness fuzz_aprs       "$L/libsdrbaseutil.a $QT_LIBS" "$QT_CFLAGS"
link_harness fuzz_ais        "$L/libsdrbaseutil.a $QT_LIBS" "$QT_CFLAGS"
link_harness fuzz_dsc        "$L/libsdrbasedsc.a $QT_LIBS" "$QT_CFLAGS"
link_harness fuzz_droneid    "$L/libsdrbaseutil.a $QT_LIBS" "$QT_CFLAGS"
link_harness fuzz_ieee802154 "$L/libsdrbaseutil.a $QT_LIBS" "$QT_CFLAGS"
link_harness fuzz_rs41       "$L/libsdrbaseradiosonde.a $L/libsdrbaseutil.a $QTGUI_LIBS $QT_LIBS" "$QT_CFLAGS $QTGUI_CFLAGS"
link_harness fuzz_paging     "$L/libmodemradiopaging.a $QT_LIBS" "$QT_CFLAGS -I$SRC/modemradiopaging"
link_harness fuzz_pagingwav  "$L/libradiopagingwav.a $QT_LIBS" "$QT_CFLAGS -I$SRC/modemradiopaging"
link_harness fuzz_preset     "$L/libsdrbasesettings.a $QT_LIBS" "$QT_CFLAGS"
link_harness fuzz_httprequest "$L/libhttpserver.a $QTNET_LIBS $QT_LIBS" "$QT_CFLAGS $QTNET_CFLAGS -I$SRC/httpserver"
link_harness fuzz_recordheader "$L/libsdrbaserecord.a $QT_LIBS" "$QT_CFLAGS"
link_harness fuzz_acars       "$L/libsdrbaseacars.a $QTNET_LIBS $QT_LIBS" "$QT_CFLAGS $QTNET_CFLAGS"
link_harness fuzz_bgl         "$L/libsdrbasebgl.a $QTPOS_LIBS $QTGUI_LIBS $QTNET_LIBS $QT_LIBS" "$QT_CFLAGS $QTNET_CFLAGS $QTPOS_CFLAGS"

# 3) Upstream's own tests, with the project's NORMAL flags (no sanitizers, no SanCov); test.sh runs them.
#  a) modemmeshcore/test/smoke.cpp (aborts on the first failed REQUIRE).
compile_lib "$OUT/test" modemmeshcore "-O2 $COVERAGE_FLAGS $QT_CFLAGS" "${MC_SRCS[@]}"
$CXX $COMMON_DEFS -O2 $COVERAGE_FLAGS $QT_CFLAGS "$SRC/modemmeshcore/test/smoke.cpp" "$OUT/test/libmodemmeshcore.a" \
  $QT_LIBS $COVERAGE_FLAGS -o "$OUT/test/modemmeshcore_smoke"
#  b) The standalone ctest projects upstream ships (Qt5 Core only): modemamps (19), modemnmt (20),
#     modemcellular (17; its 4 SIP tests need libre and are skipped by its own CMakeLists when absent),
#     and the packet demod G3RUH suite upstream CI runs (.github/workflows/packet-demod.yml).
for proj in modemamps/tests modemnmt/tests modemcellular/tests plugins/channelrx/demodpacket/tests; do
  bdir="$OUT/test/ctest-${proj//\//-}"
  cmake -S "$SRC/$proj" -B "$bdir" -G Ninja -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_CXX_FLAGS="$COVERAGE_FLAGS" -DCMAKE_EXE_LINKER_FLAGS="$COVERAGE_FLAGS"
  cmake --build "$bdir" --parallel "$MAYHEM_JOBS"
done
#  c) The 10 radiopaging self-tests (modemradiopaging/CMakeLists.txt, EXCLUDE_FROM_ALL targets), linked as
#     upstream links them: the whole modemradiopaging library (its own source list) + the sdrbase code they
#     reach + the swagger client (radiopagingpage.cpp uses SWGRadioPagingModTx/Charset).
RP_SRCS=($(sed -n '/^set(modemradiopaging_SOURCES/,/^)/p' modemradiopaging/CMakeLists.txt | grep -oE '[^ ]+\.cpp' | sed 's|^|modemradiopaging/|'))
SWG="$SRC/swagger/sdrangel/code/qt5/client"
compile_lib "$OUT/test" swagger "-O2 $COVERAGE_FLAGS $QT_CFLAGS $QTNET_CFLAGS -I$SWG" "$SWG"/*.cpp
compile_lib "$OUT/test" modemradiopaging "-O2 $COVERAGE_FLAGS $QT_CFLAGS -I$SRC/modemradiopaging -I$SWG" "${RP_SRCS[@]}" \
  sdrbase/dsp/firfilter.cpp sdrbase/dsp/interpolator.cpp sdrbase/audio/audiocompressorsnd.cpp sdrbase/util/messagerecord.cpp sdrbase/util/csv.cpp
mkdir -p "$OUT/test/radiopaging"
for t in radiopagingtest radiopaginggsctest radiopagingflextest radiopagingflexdecodertest radiopagingflexreceivertest \
         radiopagingfskmodtest radiopagingtxstreamtest radiopagingpagetest radiopagingvoiceprocessortest radiopagingcharsettest; do
  $CXX $COMMON_DEFS -O2 $COVERAGE_FLAGS $QT_CFLAGS $QTNET_CFLAGS -I$SRC/modemradiopaging -I$SRC/modemradiopaging/test -I$SWG \
    "$SRC/modemradiopaging/test/$t.cpp" "$OUT/test/libmodemradiopaging.a" "$OUT/test/libswagger.a" \
    $QTNET_LIBS $QT_LIBS $COVERAGE_FLAGS -o "$OUT/test/radiopaging/$t"
done
echo "build.sh: done"
