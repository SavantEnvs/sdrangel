// Fuzz the recording-file header readers that FileInput (plugins/samplesource/fileinput/fileinput.cpp)
// and FileSource (plugins/channeltx/filesource/filesourcesource.cpp) run on a user-opened recording:
// WavFileRecord::readHeader for .wav files (RIFF/fmt/auxi/LIST/data chunk walk) and
// FileRecord::readHeader for .sdriq files (fixed header + CRC32). Both take a std::ifstream (the Linux
// path) and, on Android, a QFile; all three ways are run. The input is written to a scratch file in
// $TMPDIR, opened the way the plugins open it, and removed after each input.
#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <string>
#include <unistd.h>
#include <QFile>
#include <QString>
#include "dsp/wavfilerecord.h"
#include "dsp/filerecord.h"

static void silent(QtMsgType, const QMessageLogContext&, const QString&) {}
static std::string g_path;

extern "C" int LLVMFuzzerInitialize(int*, char***)
{
    qInstallMessageHandler(silent);
    const char *tmp = getenv("TMPDIR");
    std::string tmpl = std::string(tmp && *tmp ? tmp : "/tmp") + "/fuzz_recordheader.XXXXXX";
    int fd = mkstemp(&tmpl[0]);
    if (fd < 0) {
        abort();
    }
    close(fd);
    g_path = tmpl;
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    {
        std::ofstream out(g_path, std::ios::binary | std::ios::trunc);
        out.write(reinterpret_cast<const char *>(data), size);
    }
    {
        std::ifstream in(g_path, std::ios::binary | std::ios::in);
        WavFileRecord::Header header;
        (void) WavFileRecord::readHeader(in, header);
    }
    {
        QFile in(QString::fromStdString(g_path));
        if (in.open(QIODevice::ReadOnly)) {
            WavFileRecord::Header header;
            (void) WavFileRecord::readHeader(in, header);
        }
    }
    {
        std::ifstream in(g_path, std::ios::binary | std::ios::in);
        FileRecord::Header header;
        (void) FileRecord::readHeader(in, header);
    }
    std::ofstream(g_path, std::ios::binary | std::ios::trunc);   // leave the scratch file empty
    return 0;
}
