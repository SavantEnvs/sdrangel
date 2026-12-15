// Fuzz the preset/configuration blob parsers (sdrbase/settings): Preset, FeatureSetPreset and
// Configuration ::deserialize, over the SimpleDeserializer TLV format. These blobs come from imported
// preset/configuration files, which are base64 then deserialize (mainwindow.cpp, devicesetpresetsdialog.cpp,
// configurationsdialog.cpp import), and from the settings file (MainSettings::load). The decoded blob is
// the input; each successful parse is serialized again, as saving does.
#include <cstdint>
#include <cstddef>
#include <QByteArray>
#include <QString>
#include "settings/preset.h"
#include "settings/featuresetpreset.h"
#include "settings/configuration.h"

static void silent(QtMsgType, const QMessageLogContext&, const QString&) {}

extern "C" int LLVMFuzzerInitialize(int*, char***)
{
    qInstallMessageHandler(silent);
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    const QByteArray blob(reinterpret_cast<const char*>(data), (int) size);
    Preset preset;
    if (preset.deserialize(blob)) {
        (void) preset.serialize();
    }
    FeatureSetPreset featureSetPreset;
    if (featureSetPreset.deserialize(blob)) {
        (void) featureSetPreset.serialize();
    }
    Configuration configuration;
    if (configuration.deserialize(blob)) {
        (void) configuration.serialize();
    }
    return 0;
}
