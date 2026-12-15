// Fuzz the SPI/EPG binary decoder (ETSI TS 102 371, modemdr): a whole SPI object as
// carried in a MOT body, decoded for both the DAB and DRM bearer domains, plus the raw
// element tree parser.
#include <cstdint>
#include <cstddef>
#include "spi.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    {
        modemdr::SPIData d;
        modemdr::SPIDecoder::decodeSI(data, size, d, modemdr::SPIDomain::DAB);
    }
    {
        modemdr::SPIData d;
        modemdr::SPIDecoder::decodeSI(data, size, d, modemdr::SPIDomain::DRM);
    }
    {
        modemdr::SPIElement e;
        modemdr::SPIElement::parse(data, size, e);
    }
    return 0;
}
