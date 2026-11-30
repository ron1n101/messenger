// messenger_gui - desktop client for the E2EE messenger (Qt Widgets, "Final design (MVP)" mockup).
//
//   messenger_gui [--server http://127.0.0.1:8000] [--lang uk|en]

#include <QApplication>
#include <QCommandLineParser>
#include <QSettings>
#include <QUrl>
#include "app/chat_engine.h"
#include "app/i18n.h"
#include "gui/chat_window.h"
#include "gui/login_window.h"
#include "gui/overlays.h"
#include "gui/theme.h"

namespace {
    // Shows the login window; when the user switches the language it's rebuilt in place.
    void showLogin(const QUrl &server, const QRect &geometry = QRect())
    {
        auto *login = new LoginWindow(server);
        login->setAttribute(Qt::WA_DeleteOnClose);
        if (geometry.isValid())
        {
            login->setGeometry(geometry);
        }
        else
        {
            login->resize(1280, 820);
        }

        QObject::connect(login, &LoginWindow::aboutRequested, login, [login]() { (new AboutOverlay(login))->open(); });
        QObject::connect(login, &LoginWindow::languageChanged, login, [login, server]() {
            QSettings().setValue("language", I18n::code());
            showLogin(server, login->geometry());
            login->close();
        });
        QObject::connect(login, &LoginWindow::authenticated, login, [login](ChatEngine *engine) {
            auto *chat = new ChatWindow(engine);
            chat->setAttribute(Qt::WA_DeleteOnClose);
            chat->resize(login->size().expandedTo(chat->minimumSize()));
            chat->move(login->pos());
            chat->show();
            login->close();
        });
        login->show();
    }
}

int main(int argc, char *argv[])
{
    QApplication app(argc, argv);
    QApplication::setOrganizationName("Tirelys");
    QApplication::setApplicationName("Tirelys");
    QApplication::setApplicationDisplayName("Tirelys");
    // Fonts and ASCII art live in a static library, so the resources have to be pulled in explicitly.
    Q_INIT_RESOURCE(gui);
    Theme::loadFonts();
    QApplication::setFont(Theme::sans(14));

    QCommandLineParser parser;
    parser.setApplicationDescription("Tirelys - end-to-end encrypted messenger (Signal Protocol)");
    parser.addHelpOption();
    QCommandLineOption serverOption("server", "Server address.", "url", "http://127.0.0.1:8000");
    QCommandLineOption langOption("lang", "Interface language: uk or en (otherwise the last one used).", "uk|en");
    parser.addOptions({serverOption, langOption});
    parser.process(app);

    // --lang wins; otherwise whatever was picked last time; Ukrainian by default.
    const QString language = parser.isSet(langOption) ? parser.value(langOption)
                                                      : QSettings().value("language", "uk").toString();
    I18n::setLanguage(I18n::fromCode(language));

    showLogin(QUrl(parser.value(serverOption)));
    return app.exec();
}
