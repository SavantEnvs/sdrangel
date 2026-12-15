// Fuzz the Journaline (ETSI TS 102 979) object parser and data-unit reassembly, and the
// in-tree DEFLATE / gzip decoders it uses (modemdr).
#include <cstdint>
#include <cstddef>
#include <vector>
#include "journaline.h"
#include "inflate.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    {
        modemdr::JournalineObject obj;
        modemdr::JournalineDecoder::parseObject(data, size, obj);
    }
    {
        // Data units, each prefixed by a 16-bit big-endian length.
        modemdr::JournalineDecoder dec;
        size_t pos = 0;
        while (pos + 2 <= size) {
            size_t len = (size_t(data[pos]) << 8) | data[pos + 1];
            pos += 2;
            if (len > size - pos) {
                len = size - pos;
            }
            dec.push(std::vector<uint8_t>(data + pos, data + pos + len));
            pos += len;
        }
    }
    {
        std::vector<uint8_t> out;
        modemdr::inflateRaw(data, size, out, 1 << 20);
    }
    {
        std::vector<uint8_t> out;
        modemdr::gunzip(data, size, out, 1 << 20);
    }
    return 0;
}
