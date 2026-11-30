#include "net/api_client.h"
#include "app/i18n.h"
#include "net/json_codec.h"
#include <QJsonDocument>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QUrlQuery>

ApiClient::ApiClient(const QUrl &serverUrl, QObject *parent)
    : QObject(parent), m_serverUrl(serverUrl)
{
}

void ApiClient::send(Method method, const QString &path, const QJsonObject &body, bool withAuth, Callback done,
                     bool mayRefresh)
{
    QUrl url = m_serverUrl;
    url.setPath(path);
    QNetworkRequest request(url);
    request.setHeader(QNetworkRequest::ContentTypeHeader, "application/json");
    if (withAuth)
    {
        request.setRawHeader("Authorization", "Bearer " + m_accessToken.toUtf8());
    }

    QNetworkReply *reply = method == Method::Post
        ? m_network.post(request, QJsonDocument(body).toJson(QJsonDocument::Compact))
        : m_network.get(request);

    connect(reply, &QNetworkReply::finished, this, [this, reply, method, path, body, withAuth, done, mayRefresh]() {
        reply->deleteLater();
        Response response;
        response.status = reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
        const QByteArray raw = reply->readAll();

        // Access token expired (it lives 15 minutes) - refresh it and retry once.
        if (response.status == 401 && withAuth && mayRefresh && !m_refreshToken.isEmpty())
        {
            refreshTokens([this, method, path, body, done](bool ok) {
                if (ok)
                {
                    send(method, path, body, true, done, false);
                }
                else
                {
                    done(Response {401, {}, I18n::t("сесія на сервері закінчилась, увійдіть знову", "your session on the server expired, please sign in again")});
                }
            });
            return;
        }

        if (response.status == 0)
        {
            response.error = I18n::t("сервер недоступний: ", "server unreachable: ") + reply->errorString();
            done(response);
            return;
        }

        const QJsonDocument document = QJsonDocument::fromJson(raw);
        if (document.isObject())
        {
            response.body = document.object();
        }
        if (response.status < 200 || response.status >= 300)
        {
            // FastAPI puts the reason into "detail" (a string or a list of validation errors).
            const QJsonValue detail = response.body.value("detail");
            response.error = QStringLiteral("HTTP %1: %2").arg(response.status)
                .arg(detail.isString() ? detail.toString() : QString::fromUtf8(raw.left(300)));
        }
        else if (!document.isObject())
        {
            response.error = I18n::t("сервер повернув не JSON-об'єкт", "the server didn't return a JSON object");
        }
        done(response);
    });
}

void ApiClient::refreshTokens(std::function<void(bool ok)> done)
{
    send(Method::Post, "/auth/refresh", QJsonObject {{"refresh_token", m_refreshToken}}, false,
         [this, done](const Response &response) {
             const QString access = response.body.value("access_token").toString();
             if (!response.ok() || access.isEmpty())
             {
                 done(false);
                 return;
             }
             m_accessToken = access;
             done(true);
         });
}

void ApiClient::registerUser(const QJsonObject &request, std::function<void(const QString &, int)> done)
{
    send(Method::Post, "/auth/register", request, false, [this, done](const Response &response) {
        if (!response.ok())
        {
            if (response.status == 409)
            {
                done(I18n::t("ім'я вже зайняте", "this name is already taken"), 409);
            }
            else if (response.status == 0)
            {
                done(I18n::t("немає з'єднання з сервером", "no connection to the server"), 0);
            }
            else
            {
                done(response.error, response.status);
            }
            return;
        }
        m_accessToken = response.body.value("access_token").toString();
        m_refreshToken = response.body.value("refresh_token").toString();
        done(m_accessToken.isEmpty() ? I18n::t("сервер не видав токен", "the server didn't return a token") : QString(), response.status);
    });
}

void ApiClient::findUser(const QString &username, std::function<void(bool, const QString &)> done)
{
    const QString path = QStringLiteral("/users/%1").arg(QString::fromUtf8(QUrl::toPercentEncoding(username)));
    send(Method::Get, path, {}, true, [done](const Response &response) {
        if (response.status == 404)
        {
            done(false, QString());
        }
        else if (!response.ok())
        {
            done(false, response.status == 0 ? I18n::t("немає з'єднання з сервером", "no connection to the server")
                                             : response.error);
        }
        else
        {
            done(true, QString());
        }
    });
}

void ApiClient::fetchBundle(const QString &username,
                            std::function<void(std::optional<PreKeyBundlePayload>, const QString &)> done)
{
    // Encode the name so it can't break the path (the server only allows [A-Za-z0-9_.-] anyway).
    const QString path = QStringLiteral("/keys/%1/bundle")
        .arg(QString::fromUtf8(QUrl::toPercentEncoding(username)));
    send(Method::Get, path, {}, true, [done](const Response &response) {
        if (!response.ok())
        {
            done(std::nullopt, response.status == 404 ? I18n::t("користувача не знайдено", "user not found") : response.error);
            return;
        }
        try
        {
            done(JsonCodec::parseBundle(response.body), QString());
        }
        catch (const ProtocolFormatError &error)
        {
            done(std::nullopt, I18n::t("некоректний пакет ключів: ", "invalid key bundle: ") + QString::fromUtf8(error.what()));
        }
    });
}
