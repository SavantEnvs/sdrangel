// Fuzz the MSFS/FSX BGL navigation-data reader (sdrbase/util/bglwaypointreader.cpp), which parses the
// user-supplied .bgl scenery files the Aircraft/Map features load waypoints from (Waypoints::readBGL).
// The input is written to a scratch .bgl file and BGLWaypointReader::read is called on it, as
// Waypoints::readBGL does. The reader caches its result as a CSV under AppDataLocation keyed on the
// path, size and mtime; that location is pointed at a private scratch directory and emptied after
// every input, so no input can see a previous one's waypoints.
#include <cstdint>
#include <cstddef>
#include <cstdlib>
#include <string>
#include <QByteArray>
#include <QDir>
#include <QFile>
#include <QMultiHash>
#include <QString>
#include <QStringList>
#include "util/bglwaypointreader.h"
#include "util/waypoints.h"

static void silent(QtMsgType, const QMessageLogContext&, const QString&) {}
static QString g_file;
static QString g_dataHome;

extern "C" int LLVMFuzzerInitialize(int*, char***)
{
    qInstallMessageHandler(silent);
    const char *tmp = getenv("TMPDIR");
    std::string tmpl = std::string(tmp && *tmp ? tmp : "/tmp") + "/fuzz_bgl.XXXXXX";
    if (!mkdtemp(&tmpl[0])) {
        abort();
    }
    const QString root = QString::fromStdString(tmpl);
    g_dataHome = root + "/data";
    QDir().mkpath(g_dataHome);
    QDir().mkpath(root + "/scenery");
    g_file = root + "/scenery/input.bgl";
    // QStandardPaths::AppDataLocation (where the reader writes its cache) follows XDG_DATA_HOME.
    setenv("XDG_DATA_HOME", g_dataHome.toUtf8().constData(), 1);
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    {
        QFile out(g_file);
        if (!out.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
            abort();
        }
        out.write(reinterpret_cast<const char *>(data), qint64(size));
    }
    QStringList errors;
    QMultiHash<QString, Waypoint *> *waypoints = BGLWaypointReader::read(g_file, &errors);
    if (waypoints) {
        qDeleteAll(*waypoints);
        delete waypoints;
    }
    QDir(g_dataHome).removeRecursively();
    QDir().mkpath(g_dataHome);
    return 0;
}
