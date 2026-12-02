#pragma once
#include <QJsonObject>
#include <QNetworkAccessManager>
#include <QObject>
#include <QString>
#include <QUrl>
#include <functional>
#include <optional>
#include "core/keybundle_adapter.h"

// The REST side of the server: registration and fetching a peer's key bundle.
// Everything is async: the callback fires once the server has answered.
class ApiClient : public QObject
{
    Q_OBJECT
public:
    explicit ApiClient(const QUrl &serverUrl, QObject *parent = nullptr);

    // Server answer: HTTP status (0 = unreachable), JSON body and an error text (empty if all is fine).
    struct Response
    {
        int status = 0;
        QJsonObject body;
        QString error;
        bool ok() const { return error.isEmpty(); }
    };
    using Callback = std::function<void(const Response &)>;

    // POST /auth/register. On success keeps the access and refresh tokens.
    // status: HTTP error code (409 = name taken), 0 = server unreachable.
    void registerUser(const QJsonObject &request, std::function<void(const QString &error, int status)> done);

    // GET /users/{username}: does this user exist?
    void findUser(const QString &username, std::function<void(bool found, const QString &error)> done);

    // POST /auth/refresh: new access token (needed before reconnecting the WebSocket).
    void refresh(std::function<void(bool ok)> done) { refreshTokens(std::move(done)); }

    // GET /keys/{username}/bundle. The server hands out (and burns) one of the peer's one-time prekeys.
    void fetchBundle(const QString &username,
                     std::function<void(std::optional<PreKeyBundlePayload> bundle, const QString &error)> done);

    QString accessToken() const { return m_accessToken; }
    QUrl serverUrl() const { return m_serverUrl; }

private:
    enum class Method { Get, Post };

    // One request. On 401 it refreshes the access token once via /auth/refresh and tries again.
    void send(Method method, const QString &path, const QJsonObject &body, bool withAuth, Callback done,
              bool mayRefresh = true);
    void refreshTokens(std::function<void(bool ok)> done);

    QNetworkAccessManager m_network;
    QUrl m_serverUrl;
    QString m_accessToken;
    QString m_refreshToken;
};
