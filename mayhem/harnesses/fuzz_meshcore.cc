// Fuzz MeshCore LoRa frame decoding (modemmeshcore Packet::decodeFrame): header and path
// parsing, ADVERT signature checking, and trial decryption of TXT_MSG/GRP_TXT/ANON_REQ.
// The frame is decoded once without keys and once with a fixed key spec list, so every
// decode path that needs a key is reached deterministically.
#include <cstdint>
#include <cstddef>
#include <QByteArray>
#include <QString>
#include "meshcorepacket.h"

static void silent(QtMsgType, const QMessageLogContext&, const QString&) {}

extern "C" int LLVMFuzzerInitialize(int*, char***)
{
    qInstallMessageHandler(silent);
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    const QByteArray frame(reinterpret_cast<const char*>(data), (int) size);
    {
        modemmeshcore::DecodeResult r;
        modemmeshcore::Packet::decodeFrame(frame, r);
    }
    {
        static const QString keys = QStringLiteral(
            "channel:public=8b3387e9c5cdea6ac9e5edbaa115cd72;"
            "identity=0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20");
        modemmeshcore::DecodeResult r;
        modemmeshcore::Packet::decodeFrame(frame, r, keys);
    }
    return 0;
}
