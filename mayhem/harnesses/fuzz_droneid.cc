// Fuzz the DJI DroneID message decoder (sdrbase/util/droneid): DroneIDMessage::decode on the
// descrambled bytes, as the DroneID demodulator does (droneiddemod.cpp), then its text rendering.
#include <cstdint>
#include <cstddef>
#include <QByteArray>
#include <QString>
#include "util/droneid.h"

static void silent(QtMsgType, const QMessageLogContext&, const QString&) {}

extern "C" int LLVMFuzzerInitialize(int*, char***)
{
    qInstallMessageHandler(silent);
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    const QByteArray bytes(reinterpret_cast<const char*>(data), (int) size);
    (void) DroneIDMessage::messageLength(bytes);
    DroneIDMessage *msg = DroneIDMessage::decode(bytes);
    if (msg) {
        (void) msg->toString();
        delete msg;
    }
    return 0;
}
