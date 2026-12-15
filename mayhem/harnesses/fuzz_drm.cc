// Fuzz the DRM service-information and data parsers (modemdrm): SDC data fields (entity
// parsing and merging), FAC information bits, and the packet-mode demultiplexer.
// The first byte selects the parser, the rest is its input.
#include <cstdint>
#include <cstddef>
#include <vector>
#include "drmsdc.h"
#include "drmfac.h"
#include "drmdata.h"
#include "drmparameters.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 2) {
        return -1;
    }
    const uint8_t sel = data[0];
    data++;
    size--;
    switch (sel % 3) {
    case 0: {
        // SDC data field bytes (after the AFS index), merged into an aggregate twice.
        std::vector<uint8_t> bytes(data, data + size);
        modemdrm::SDCData block;
        modemdrm::SDCData aggregate;
        std::string error;
        if (modemdrm::SDCParser::parseDataField(sel >> 4, bytes, block, &error, sel & 8)) {
            modemdrm::SDCParser::mergeBlock(aggregate, block);
            modemdrm::SDCParser::mergeBlock(aggregate, block);
            modemdrm::SDCParser::promoteNextConfiguration(aggregate);
        }
        break;
    }
    case 1: {
        // FAC information bits, one bit per input byte.
        const modemdrm::Mode mode = static_cast<modemdrm::Mode>((sel >> 2) % 5);
        std::vector<uint8_t> bits;
        for (size_t i = 0; i < size; i++) {
            bits.push_back(data[i] & 1);
        }
        modemdrm::FACData fac;
        if (modemdrm::FACDecoder::decodeBits(mode, bits, fac)) {
            modemdrm::FACServiceCache cache;
            cache.observe(fac);
        }
        break;
    }
    default: {
        // Packet-mode stream frames: [1 packet-length selector][1 packet id/flags] then frames.
        if (size < 3) {
            return -1;
        }
        const int packetLength = 1 + data[0];
        const int packetId = data[1] & 3;
        const bool dataUnits = data[1] & 4;
        modemdrm::DRMPacketDemultiplexer demux;
        std::vector<std::vector<uint8_t>> completed;
        size_t pos = 2;
        const size_t frameLen = size_t(packetLength) * 4;
        while (pos < size) {
            size_t len = std::min(frameLen, size - pos);
            demux.push(std::vector<uint8_t>(data + pos, data + pos + len), packetLength, packetId,
                dataUnits, completed);
            pos += len;
        }
        break;
    }
    }
    return 0;
}
