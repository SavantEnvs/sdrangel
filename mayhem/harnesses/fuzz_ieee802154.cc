// Fuzz the IEEE 802.15.4 MAC frame decoder (sdrbase/util/ieee_802_15_4): IEEE_802_15_4_FrameDecoder::decode
// on a received PSDU, as the 802.15.4 demodulator does (ieee_802_15_4_demod.cpp), then its text rendering.
// The first input byte chooses whether the PSDU carries an FCS (the decoder's hasFCS argument).
#include <cstdint>
#include <cstddef>
#include <QByteArray>
#include <QString>
#include "util/ieee_802_15_4.h"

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
    const bool hasFCS = data[0] & 1;
    const QByteArray psdu(reinterpret_cast<const char*>(data + 1), (int) (size - 1));
    IEEE_802_15_4_FrameDecoder mac;
    mac.decode(psdu, hasFCS);
    (void) mac.toString();
    return 0;
}
