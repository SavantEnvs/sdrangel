// Fuzz the ACARS block parser and application-text decoders (sdrbase/util/acarsmessage.cpp) and the
// multi-block assembler, the way AcarsDemodWorker::processAcarsMessage
// (plugins/channelrx/demodacars/acarsdemodworker.cpp) runs them on each demodulated block:
// AcarsMessage::decode on the block, then AcarsMultipartAssembler::add, and once an assembly is complete,
// AcarsMessage::decode again on the combined text. toString() and getPosition() are what the GUI table
// and the map read. A fresh assembler per input; the airport database (m_airportInfo) is left unloaded,
// as when the OurAirports file has not been downloaded, so nothing is read from disk.
// Input: a sequence of blocks [len:1][len bytes].
#include <cstdint>
#include <cstddef>
#include <QByteArray>
#include <QDateTime>
#include <QScopedPointer>
#include <QString>
#include "util/acarsmessage.h"
#include "util/acarsmultipartassembler.h"
#include <typeinfo>

// AcarsMessage has virtual members but no virtual destructor, and the worker deletes the decoded subclass
// through an AcarsMessage pointer (QScopedPointer<AcarsMessage>): ASan reports new-delete-type-mismatch on
// every decoded message with a known label (an upstream bug, reported in the PR). Deleting it as its
// dynamic type here destroys it fully, so the parsers behind it stay reachable and nothing leaks.
template <typename T> static bool destroyAs(AcarsMessage *m)
{
    if (typeid(*m) != typeid(T)) {
        return false;
    }
    delete static_cast<T *>(m);
    return true;
}

struct AcarsDeleter {
    static void cleanup(AcarsMessage *m)
    {
        if (!m) {
            return;
        }
        if (destroyAs<AcarsATCCommunications>(m)
            || destroyAs<AcarsATISReport>(m)
            || destroyAs<AcarsATSFacilitiesNotification>(m)
            || destroyAs<AcarsDataTransceiverAutoTune>(m)
            || destroyAs<AcarsDepartureClearanceResponse>(m)
            || destroyAs<AcarsEventReport>(m)
            || destroyAs<AcarsFlightStatus>(m)
            || destroyAs<AcarsFlightSystemsMessage>(m)
            || destroyAs<AcarsGroundUTCRequest>(m)
            || destroyAs<AcarsInReport>(m)
            || destroyAs<AcarsLoadsheet>(m)
            || destroyAs<AcarsMediaAdvisory>(m)
            || destroyAs<AcarsMessageFromSubsystem>(m)
            || destroyAs<AcarsMeteorologicalReport>(m)
            || destroyAs<AcarsOceanicClearanceReadback>(m)
            || destroyAs<AcarsOceanicClearanceResponse>(m)
            || destroyAs<AcarsOffReport>(m)
            || destroyAs<AcarsOnReport>(m)
            || destroyAs<AcarsOpsReport>(m)
            || destroyAs<AcarsOutReport>(m)
            || destroyAs<AcarsOutReturnInReport>(m)
            || destroyAs<AcarsPositionReport>(m)
            || destroyAs<AcarsRequestATISReport>(m)
            || destroyAs<AcarsRequestOceanicClearance>(m)
            || destroyAs<AcarsShortOooiReport>(m)
            || destroyAs<AcarsSquitter>(m)
            || destroyAs<AcarsWeatherRequest>(m)) {
            return;
        }
        delete m;   // a plain AcarsMessage
    }
};

static void silent(QtMsgType, const QMessageLogContext&, const QString&) {}

extern "C" int LLVMFuzzerInitialize(int*, char***)
{
    qInstallMessageHandler(silent);
    return 0;
}

static void render(AcarsMessage *message)
{
    (void) message->toString();
    float latitude, longitude;
    int altitude;
    (void) message->getPosition(latitude, longitude, altitude);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    AcarsMultipartAssembler assembler;
    QDateTime received(QDate(2024, 1, 1), QTime(12, 0, 0), Qt::UTC);   // fixed: depends only on the input
    quint64 sourceId = 0;
    size_t pos = 0;
    while (pos < size) {
        size_t len = data[pos++];
        if (len > size - pos) {
            len = size - pos;
        }
        QByteArray messageBytes(reinterpret_cast<const char *>(data + pos), int(len));
        pos += len;
        received = received.addSecs(2);
        // The worker returns on an empty block and maps a trailing 0xff to 0x7f before decoding.
        if (messageBytes.isEmpty()) {
            continue;
        }
        if (messageBytes[messageBytes.size() - 1] == (char) 0xff) {
            messageBytes[messageBytes.size() - 1] = 0x7f;
        }
        AcarsMessage *message = AcarsMessage::decode(messageBytes);
        if (!message) {
            continue;
        }
        QScopedPointer<AcarsMessage, AcarsDeleter> owner(message);
        message->m_dateTime = received;

        AcarsMultipartAssembler::Part part;
        part.m_sourceId = ++sourceId;
        part.m_received = received;
        part.m_uplink = message->m_uplink;
        part.m_address = message->m_address;
        part.m_label = message->m_label;
        part.m_subLabel = message->m_subLabel;
        part.m_blockId = message->m_blockId;
        part.m_originator = message->m_originator;
        part.m_messageNumber = message->m_messageNumber;
        if (!message->m_blockSequence.isEmpty()) {
            part.m_blockSequence = message->m_blockSequence[0];
        }
        part.m_text = message->m_text;
        part.m_more = message->m_multiBlock;

        AcarsMultipartAssembler::Result multipart = assembler.add(part);
        if (multipart.m_assembly && multipart.m_assembly->m_status == AcarsMultipartAssembler::Complete
            && multipart.m_assembly->m_combinedText != message->m_text) {
            AcarsMessage *whole = AcarsMessage::decode(messageBytes, multipart.m_assembly->m_combinedText);
            if (whole) {
                whole->m_dateTime = received;
                owner.reset(whole);
                message = whole;
            }
        }
        render(message);
    }
    return 0;
}
