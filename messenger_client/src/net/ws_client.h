#pragma once
#include <QJsonObject>
#include <QObject>
#include <QUrl>
#include <QWebSocket>

// WebSocket /ws?token=...: encrypted messages travel over it as JSON frames.
class WsClient : public QObject
{
    Q_OBJECT
public:
    explicit WsClient(QObject *parent = nullptr);

    // http://host:port -> ws://host:port/ws?token=..., https -> wss.
    static QUrl makeUrl(const QUrl &serverUrl, const QString &accessToken);

    void open(const QUrl &serverUrl, const QString &accessToken);
    void close();
    bool isConnected() const;
    void sendJson(const QJsonObject &frame);

signals:
    void connected();
    // closeCode 1008 = the server rejected the token.
    void disconnected(int closeCode, const QString &reason);
    void frameReceived(const QJsonObject &frame);
    void protocolError(const QString &reason);

private:
    QWebSocket m_socket;
};
