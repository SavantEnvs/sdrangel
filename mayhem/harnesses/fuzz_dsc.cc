// Fuzz the DSC (Digital Selective Calling) symbol decoder and message parser (sdrbase/util/dsc) the way
// the DSC demodulator drives them (dscdemodsink.cpp): DSCDecoder::init with a phasing offset, then one
// 10-bit symbol at a time until the decoder reports a message, which is parsed with DSCMessage
// (via getMessage) and rendered as text and in YaDD format. The decoder is re-initialised after each
// message, as the sink does. Input: byte 0 = phasing offset (mod 10), then a bit stream, MSB first.
#include <cstdint>
#include <cstddef>
#include <QByteArray>
#include <QDateTime>
#include <QString>
#include "util/dsc.h"

static void silent(QtMsgType, const QMessageLogContext&, const QString&) {}

extern "C" int LLVMFuzzerInitialize(int*, char***)
{
    qInstallMessageHandler(silent);
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 1) {
        return -1;
    }
    const int offset = data[0] % 10;
    // Fixed time stamp: the result depends only on the input.
    const QDateTime dateTime(QDate(2024, 1, 1), QTime(12, 0, 0), Qt::UTC);
    DSCDecoder decoder;
    decoder.init(offset);
    const size_t nbits = (size - 1) * 8;
    for (size_t bit = 0; bit + 10 <= nbits; bit += 10) {
        int bits = 0;
        for (size_t i = bit; i < bit + 10; i++) {
            bits = (bits << 1) | ((data[1 + i / 8] >> (7 - i % 8)) & 1);
        }
        if (decoder.decodeBits(bits)) {
            DSCMessage message(decoder.getMessage(), dateTime);
            (void) message.toString();
            (void) message.toYaddNetFormat(QString("fuzz"), 2187500);
            decoder.init(offset);
        }
    }
    return 0;
}
