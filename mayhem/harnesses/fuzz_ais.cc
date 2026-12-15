// Fuzz the AIS message decoder (sdrbase/util/ais): AISMessage::decode on a received AIS payload
// (every message type), then the decoded message's text rendering, as the AIS demodulator does.
#include <cstdint>
#include <cstddef>
#include <QByteArray>
#include <QString>
#include "util/ais.h"

static void silent(QtMsgType, const QMessageLogContext&, const QString&) {}

extern "C" int LLVMFuzzerInitialize(int*, char***)
{
    qInstallMessageHandler(silent);
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    const QByteArray payload(reinterpret_cast<const char*>(data), (int) size);
    AISMessage *m = AISMessage::decode(payload);
    if (m) {
        (void) m->getType();
        (void) m->toString();
        (void) m->toHex();
        (void) m->toNMEA();
        delete m;
    }
    return 0;
}
