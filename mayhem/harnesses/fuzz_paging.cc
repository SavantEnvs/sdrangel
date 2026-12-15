// Fuzz the radio paging decoders (modemradiopaging): the POCSAG and GSC bit-stream decoders (feed()
// per received symbol, as their receivers do) and the FLEX frame decoder (decodeFrame on received
// frames, as RadioPagingFlexReceiver does). The first input byte picks the decoder and its options;
// the rest is the received data (bits MSB first for POCSAG/GSC, FLEX frames for FLEX).
#include <cstdint>
#include <cstddef>
#include <vector>
#include <QString>
#include "radiopagingpocsagdecoder.h"
#include "radiopaginggscdecoder.h"
#include "radiopagingflexdecoder.h"

static void silent(QtMsgType, const QMessageLogContext&, const QString&) {}

extern "C" int LLVMFuzzerInitialize(int*, char***)
{
    qInstallMessageHandler(silent);
    return 0;
}

template <typename D>
static void feedBits(D& decoder, const uint8_t *data, size_t size)
{
    for (size_t i = 0; i < size; i++) {
        for (int b = 7; b >= 0; b--) {
            decoder.feed((data[i] >> b) & 1);
        }
        while (decoder.hasMessage()) {
            (void) decoder.takeMessage();
        }
    }
    decoder.flush();
    while (decoder.hasMessage()) {
        (void) decoder.takeMessage();
    }
}

static uint32_t getU32(const uint8_t *p)
{
    return ((uint32_t) p[0] << 24) | ((uint32_t) p[1] << 16) | ((uint32_t) p[2] << 8) | p[3];
}

// FLEX: a sequence of frames. Each frame: 1 byte (mode, inverted, hasFiw, erasure flags), 4 bytes FIW,
// then 88 words of 4 bytes for each phase of the mode (missing bytes read as 0).
static void fuzzFlex(const uint8_t *data, size_t size)
{
    RadioPagingFlexDecoder decoder;
    size_t pos = 0;
    while (pos + 5 <= size) {
        const uint8_t flags = data[pos];
        RadioPagingFlexDecoder::RxFrame frame;
        frame.m_mode = (RadioPagingFlex::Mode) (flags & 3);
        frame.m_inverted = (flags >> 2) & 1;
        frame.m_hasFiw = (flags >> 3) & 1;
        frame.m_fiw = getU32(data + pos + 1);
        frame.m_cycle = (frame.m_fiw >> 4) % 15;
        frame.m_frame = (frame.m_fiw >> 8) & 127;
        frame.m_roaming = (frame.m_fiw >> 15) & 1;
        frame.m_repeat = (frame.m_fiw >> 16) & 1;
        frame.m_traffic = frame.m_fiw & 15;
        pos += 5;
        const int phases = RadioPagingFlex::phaseCount(frame.m_mode);
        frame.m_phases.resize(phases);
        for (int p = 0; p < phases; p++) {
            RadioPagingFlexDecoder::RxPhase& phase = frame.m_phases[p];
            phase.m_name = (char) ('A' + p);
            phase.m_words.assign(RadioPagingFlex::m_wordsPerFrame, 0);
            for (int w = 0; w < RadioPagingFlex::m_wordsPerFrame; w++) {
                uint8_t b[4] = {0, 0, 0, 0};
                for (int i = 0; i < 4 && pos < size; i++) {
                    b[i] = data[pos++];
                }
                phase.m_words[w] = getU32(b);
            }
            if (flags & 0x10) {
                // Mark the codewords whose top bit pattern says so as lost (carrier lost).
                phase.m_erased.assign(RadioPagingFlex::m_wordsPerFrame, 0);
                for (int w = 0; w < RadioPagingFlex::m_wordsPerFrame; w++) {
                    phase.m_erased[w] = (phase.m_words[w] & 0x3) == 0x3;
                }
            }
        }
        (void) decoder.decodeFrame(frame);
    }
    (void) decoder.flush();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 1) {
        return -1;
    }
    const uint8_t sel = data[0];
    data++;
    size--;
    switch (sel % 3) {
    case 0: {
        RadioPagingPocsagDecoder decoder((sel & 0x80) ? RadioPagingPocsagDecoder::Inverted : RadioPagingPocsagDecoder::Normal);
        feedBits(decoder, data, size);
        break;
    }
    case 1: {
        RadioPagingGscDecoder decoder((sel & 0x80) ? RadioPagingGscDecoder::Inverted : RadioPagingGscDecoder::Normal);
        feedBits(decoder, data, size);
        break;
    }
    default:
        fuzzFlex(data, size);
        break;
    }
    return 0;
}
