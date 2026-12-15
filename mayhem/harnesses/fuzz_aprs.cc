// Fuzz the AX.25 frame parser and the APRS information-field parser (sdrbase/util ax25, aprs),
// as the packet demodulator and APRS feature use them on received frames: AX25Packet::decode on
// the frame, then APRSPacket::decode and its text rendering.
#include <cstdint>
#include <cstddef>
#include <QByteArray>
#include <QString>
#include "util/ax25.h"
#include "util/aprs.h"

static void silent(QtMsgType, const QMessageLogContext&, const QString&) {}

extern "C" int LLVMFuzzerInitialize(int*, char***)
{
    qInstallMessageHandler(silent);
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    const QByteArray frame(reinterpret_cast<const char*>(data), (int) size);
    AX25Packet ax25;
    if (!ax25.decode(frame)) {
        return 0;
    }
    APRSPacket aprs;
    if (aprs.decode(ax25)) {
        (void) aprs.toText(true, true, '\n', size & 1, size % 3, size & 2, size & 4);
        (void) aprs.toTNC2(QString("IGATE"));
    }
    return 0;
}
