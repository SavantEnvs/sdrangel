// Fuzz the DAB post-FEC parsers (modemdab): FIC/FIG ensemble database, X-PAD (dynamic
// label, DL Plus, MOT/Journaline in PAD), packet-mode data groups and the DAB+ superframe
// framer. The first byte selects the parser, the rest is its input.
#include <cstdint>
#include <cstddef>
#include <vector>
#include "dabensemble.h"
#include "dabpad.h"
#include "dabmsc.h"
#include "dabaudioframing.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 2) {
        return -1;
    }
    const uint8_t sel = data[0];
    data++;
    size--;
    switch (sel % 4) {
    case 0: {
        // FIB data fields (30 bytes each, CRC already checked by the receiver).
        modemdab::DABEnsemble ens;
        for (size_t pos = 0; pos + 30 <= size; pos += 30) {
            ens.processFIB(data + pos);
        }
        break;
    }
    case 1: {
        // PAD of successive audio frames: [1 len][len bytes X-PAD][2 bytes F-PAD]
        modemdab::DABPADDecoder pad;
        if (size > 0) {
            pad.setMOTApplicationType(12);
            pad.setJournalineApplicationType(data[0] & 0x1f);
        }
        size_t pos = 1;
        while (pos + 1 <= size) {
            size_t len = data[pos++];
            if (len + 2 > size - pos) {
                break;
            }
            std::vector<uint8_t> frame(data + pos, data + pos + len + 2);
            pos += len + 2;
            pad.process(frame.data() + len, (int) len, frame.data() + len);
            pad.labelUpdated();
        }
        break;
    }
    case 2: {
        // Packet-mode logical frames of 24*n bytes, first byte = address and data-group flag.
        modemdab::DABPacketDecoder pkt;
        std::vector<std::vector<uint8_t>> completed;
        const int address = data[0] & 0x7f;
        const bool groups = data[0] & 0x80;
        size_t pos = 1;
        while (pos < size) {
            size_t len = std::min<size_t>(96, size - pos);
            pkt.push(data + pos, (int) len, address, groups, completed);
            pos += len;
        }
        break;
    }
    default: {
        // DAB+ logical frames (subchannel frames of 24 ms).
        modemdab::DABPlusFramer framer;
        modemdab::DABPlusSuperframe sf;
        const size_t frameLen = 24 * (1 + (data[0] % 16));
        size_t pos = 1;
        while (pos + frameLen <= size) {
            framer.push(data + pos, (int) frameLen, sf);
            pos += frameLen;
        }
        break;
    }
    }
    return 0;
}
