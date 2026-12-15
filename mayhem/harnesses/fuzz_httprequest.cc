// Fuzz the embedded HTTP server's request parser (httpserver/httprequest, the parser in front of the
// REST WebAPI): HttpRequest::readFromSocket is driven exactly as HttpConnectionHandler::read does
// (loop while bytes are available and the request is neither complete nor aborted), then the parsed
// parts are read back. The socket is a QTcpSocket whose read side serves the fuzz input from memory,
// so no network or event loop is involved.
#include <cstdint>
#include <cstddef>
#include <cstring>
#include <QByteArray>
#include <QCoreApplication>
#include <QTcpSocket>
#include "httprequest.h"
#include "httplistenersettings.h"

static void silent(QtMsgType, const QMessageLogContext&, const QString&) {}

class InputSocket : public QTcpSocket
{
public:
    InputSocket(const char *data, qint64 size) : m_data(data), m_size(size), m_pos(0)
    {
        setOpenMode(QIODevice::ReadOnly | QIODevice::Unbuffered);
    }
    qint64 bytesAvailable() const override { return m_size - m_pos; }
    bool canReadLine() const override { return memchr(m_data + m_pos, '\n', m_size - m_pos) != nullptr; }
    bool atEnd() const override { return m_pos >= m_size; }
protected:
    qint64 readData(char *data, qint64 maxSize) override
    {
        const qint64 n = qMin(maxSize, m_size - m_pos);
        if (n > 0) {
            memcpy(data, m_data + m_pos, n);
            m_pos += n;
        }
        return n;
    }
    qint64 readLineData(char *data, qint64 maxSize) override { return QIODevice::readLineData(data, maxSize); }
    qint64 writeData(const char *, qint64 size) override { return size; }
private:
    const char *m_data;
    qint64 m_size;
    qint64 m_pos;
};

extern "C" int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    qInstallMessageHandler(silent);
    // Uploaded multipart files go to QTemporaryFile, which needs the application to exist.
    static QCoreApplication app(*argc, *argv);
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    InputSocket socket(reinterpret_cast<const char*>(data), (qint64) size);
    qtwebapp::HttpListenerSettings settings;
    qtwebapp::HttpRequest request(&settings);
    while (socket.bytesAvailable()
        && request.getStatus() != qtwebapp::HttpRequest::complete
        && request.getStatus() != qtwebapp::HttpRequest::abort)
    {
        request.readFromSocket(&socket);
    }
    if (request.getStatus() == qtwebapp::HttpRequest::complete) {
        (void) request.getMethod();
        (void) request.getPath();
        (void) request.getHeaderMap();
        (void) request.getParameterMap();
        (void) request.getBody();
        (void) request.getCookieMap();
        (void) request.getParameter("file");
        (void) request.getUploadedFile("file");
    }
    return 0;
}
