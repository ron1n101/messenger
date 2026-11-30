#include "net/ws_client.h"
#include "app/i18n.h"
#include <QJsonDocument>
#include <QUrlQuery>

WsClient::WsClient(QObject *parent) : QObject(parent)
{
    connect(&m_socket, &QWebSocket::connected, this, &WsClient::connected);
    connect(&m_socket, &QWebSocket::disconnected, this, [this]() {
        // A failed handshake (e.g. HTTP 404) has no close reason, only an error string.
        const QString reason = m_socket.closeReason().isEmpty() ? m_socket.errorString() : m_socket.closeReason();
        emit disconnected(static_cast<int>(m_socket.closeCode()), reason);
    });
    connect(&m_socket, &QWebSocket::textMessageReceived, this, [this](const QString &text) {
        const QJsonDocument document = QJsonDocument::fromJson(text.toUtf8());
        if (!document.isObject())
        {
            emit protocolError(I18n::t("сервер надіслав не JSON-об'єкт", "the server sent something that isn't a JSON object"));
            return;
        }
        emit frameReceived(document.object());
    });
}

QUrl WsClient::makeUrl(const QUrl &serverUrl, const QString &accessToken)
{
    QUrl url = serverUrl;
    url.setScheme(serverUrl.scheme() == QLatin1String("https") ? "wss" : "ws");
    url.setPath("/ws");
    QUrlQuery query;
    query.addQueryItem("token", accessToken);
    url.setQuery(query);
    return url;
}

void WsClient::open(const QUrl &serverUrl, const QString &accessToken)
{
    m_socket.open(makeUrl(serverUrl, accessToken));
}

void WsClient::close()
{
    m_socket.close();
}

bool WsClient::isConnected() const
{
    return m_socket.state() == QAbstractSocket::ConnectedState;
}

void WsClient::sendJson(const QJsonObject &frame)
{
    m_socket.sendTextMessage(QString::fromUtf8(QJsonDocument(frame).toJson(QJsonDocument::Compact)));
}
