// Fuzz the RS41 radiosonde frame decoder (sdrbase/util/radiosonde): each frame goes through
// RS41Frame::decode, then updates a calibration subframe and is rendered with the calibrated
// measurements, as the radiosonde demodulator and GUI do (radiosondedemod.cpp, radiosondedemodgui.cpp).
// Input: a sequence of frames, each preceded by a 2-byte big-endian length, so that one input can
// carry several frames into the same subframe (the calibration data spans frames).
#include <cstdint>
#include <cstddef>
#include <QByteArray>
#include <QString>
#include "util/radiosonde.h"

static void silent(QtMsgType, const QMessageLogContext&, const QString&) {}

extern "C" int LLVMFuzzerInitialize(int*, char***)
{
    qInstallMessageHandler(silent);
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    RS41Subframe subframe;
    size_t pos = 0;
    while (pos + 2 <= size) {
        size_t len = ((size_t) data[pos] << 8) | data[pos + 1];
        pos += 2;
        if (len > size - pos) {
            len = size - pos;
        }
        const QByteArray ba(reinterpret_cast<const char*>(data + pos), (int) len);
        pos += len;
        // Contract: RS41Frame takes a whole frame of getFrameLength(frame type) bytes. The demodulator only
        // emits a frame once it holds that many bytes (radiosondedemodsink.cpp: byteCount >= RS41_LENGTH_STD,
        // then length = RS41Frame::getFrameLength(frameType)), so shorter chunks never reach the decoder.
        if ((ba.size() <= RS41_OFFSET_FRAME_TYPE)
            || (ba.size() < RS41Frame::getFrameLength((uint8_t) ba[RS41_OFFSET_FRAME_TYPE]))) {
            continue;
        }
        RS41Frame *frame = RS41Frame::decode(ba);
        if (!frame) {
            continue;
        }
        subframe.update(frame);
        (void) frame->toHex();
        (void) frame->getPressureString(&subframe);
        (void) frame->getTemperatureString(&subframe);
        (void) frame->getHumidityString(&subframe);
        (void) frame->getHumidityTemperatureFloat(&subframe);
        delete frame;
    }
    (void) subframe.getType();
    (void) subframe.getFrequencyMHz();
    (void) subframe.getBurstKillStatus();
    (void) subframe.getBurstKillTimer();
    return 0;
}
