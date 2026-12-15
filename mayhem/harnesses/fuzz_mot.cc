// Fuzz the DAB/DRM MOT (EN 301 234) object and directory decoders and the SPI carousel
// (modemdr). The input is a sequence of MSC data groups, each prefixed by a 16-bit
// big-endian length; every group is pushed to a fresh decoder of each kind.
#include <cstdint>
#include <cstddef>
#include <vector>
#include "mot.h"
#include "spi.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    modemdr::MOTDecoder mot;
    modemdr::MOTDirectoryDecoder dir;
    modemdr::SPIDecoder spi;
    std::vector<modemdr::MOTObject> completed;
    if (size > 0) {
        dir.setProfiles(std::vector<uint8_t>(1, data[0]));
    }
    size_t pos = 0;
    while (pos + 2 <= size) {
        size_t len = (size_t(data[pos]) << 8) | data[pos + 1];
        pos += 2;
        if (len > size - pos) {
            len = size - pos;
        }
        std::vector<uint8_t> group(data + pos, data + pos + len);
        pos += len;
        mot.push(group, completed);
        dir.push(group);
        spi.push(group);
    }
    (void) dir.website();
    (void) spi.files();
    return 0;
}
