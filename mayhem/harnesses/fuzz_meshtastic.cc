// Fuzz Meshtastic LoRa frame decoding (modemmeshtastic Packet::decodeFrame): the radio header,
// AES-CTR decryption with the channel key, and the protobuf payload decoders. Decoded once
// with the built-in key list and once with a fixed list (default PSK, unencrypted, a hex key).
#include <cstdint>
#include <cstddef>
#include <QByteArray>
#include <QString>
#include "meshtasticpacket.h"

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
        modemmeshtastic::DecodeResult r;
        modemmeshtastic::Packet::decodeFrame(frame, r);
    }
    {
        static const QString keys = QStringLiteral("default,none,hex:000102030405060708090a0b0c0d0e0f");
        modemmeshtastic::DecodeResult r;
        modemmeshtastic::Packet::decodeFrame(frame, r, keys);
    }
    return 0;
}
