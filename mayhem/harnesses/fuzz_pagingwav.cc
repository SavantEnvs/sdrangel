// Fuzz the WAV reader of the radio paging modulator (modemradiopaging/radiopagingwav): voice pages are
// WAV files read with RadioPagingWav::load -> decode (radiopagingmod.cpp, pagingvoiceplayer.cpp: RIFF chunk walk, sample conversion,
// resampling to the modulator rate with sdrbase's Interpolator). Called both ways the modulator does:
// with a length limit that refuses long files, and with trimming.
#include <cstdint>
#include <cstddef>
#include <string>
#include <vector>
#include <QString>
#include "radiopagingwav.h"

static void silent(QtMsgType, const QMessageLogContext&, const QString&) {}

extern "C" int LLVMFuzzerInitialize(int*, char***)
{
    qInstallMessageHandler(silent);
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    const std::vector<uint8_t> file(data, data + size);
    std::string error;
    RadioPagingWav::Audio audio;
    (void) RadioPagingWav::decode(file, audio, error, 2.0, false);
    RadioPagingWav::Audio trimmed;
    (void) RadioPagingWav::decode(file, trimmed, error, 2.0, true);
    return 0;
}
