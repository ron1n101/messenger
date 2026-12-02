// messenger_cli - console client for the E2EE messenger.
//
//   messenger_cli --user alice --password secret123 [--server http://127.0.0.1:8000] [--lab] [--lang en]
//
// Commands come from stdin, so you can type them or feed a file:
//   messenger_cli ... < alice.cmds   (that's how the scripts in scripts/ work).

#include <QCommandLineParser>
#include <QCoreApplication>
#include <QMetaObject>
#include <QUrl>
#include <cstdio>
#include <cstdlib>
#include <iostream>
#include <memory>
#include <string>
#include <thread>
#include "app/chat_engine.h"
#include "app/i18n.h"
#include "cli/command_runner.h"

int main(int argc, char *argv[])
{
    QCoreApplication app(argc, argv);
    QCoreApplication::setApplicationName("messenger_cli");

    QCommandLineParser parser;
    parser.setApplicationDescription("Console client for the E2EE messenger (Signal Protocol)");
    parser.addHelpOption();
    QCommandLineOption serverOption("server", "Server address.", "url", "http://127.0.0.1:8000");
    QCommandLineOption userOption("user", "Username (registered on start).", "name");
    QCommandLineOption passwordOption("password", "Password (at least 8 characters).", "password");
    QCommandLineOption labOption("lab", "Enable the lab commands /replay, /tamper, /reorder.");
    QCommandLineOption langOption("lang", "Language of the messages: uk (default) or en.", "uk|en", "uk");
    parser.addOptions({serverOption, userOption, passwordOption, labOption, langOption});
    parser.process(app);
    I18n::setLanguage(I18n::fromCode(parser.value(langOption)));

    const QString user = parser.value(userOption);
    const QString password = parser.value(passwordOption);
    const QUrl server(parser.value(serverOption));
    if (user.isEmpty() || password.isEmpty() || !server.isValid() || server.host().isEmpty())
    {
        std::cerr << "--user and --password are required (and a valid --server). See --help.\n";
        return 2;
    }

    // The engine lives in a unique_ptr so we can destroy it (and wipe the keys) explicitly before exit.
    auto enginePtr = std::make_unique<ChatEngine>(server, user, password);
    ChatEngine &engine = *enginePtr;
    CommandRunner runner(engine, parser.isSet(labOption));
    int exitCode = 0;

    QObject::connect(&engine, &ChatEngine::logLine, &runner, &CommandRunner::printLine);
    QObject::connect(&engine, &ChatEngine::ready, &runner, [&runner, &parser, &labOption]() {
        CommandRunner::printHelp(parser.isSet(labOption));
        runner.start();
    });
    QObject::connect(&engine, &ChatEngine::failed, &app, [&exitCode](const QString &reason) {
        CommandRunner::printLine(QStringLiteral("ERROR"), reason);
        exitCode = 1;
        QCoreApplication::quit();
    });

    // Reading stdin happens on its own thread (getline blocks). Each line is posted
    // to the main thread through Qt's event queue, where CommandRunner picks it up.
    std::thread([&runner]() {
        std::string line;
        while (std::getline(std::cin, line))
        {
            const QString text = QString::fromStdString(line);
            QMetaObject::invokeMethod(&runner, [&runner, text]() { runner.enqueueLine(text); }, Qt::QueuedConnection);
        }
        QMetaObject::invokeMethod(&runner, [&runner]() { runner.enqueueEndOfInput(); }, Qt::QueuedConnection);
    }).detach();

    engine.start();
    const int result = app.exec();

    // Keys and sessions get wiped in the store destructors.
    enginePtr.reset();
    // The input thread may still be blocked in getline - just end the process.
    std::fflush(stdout);
    std::_Exit(exitCode != 0 ? exitCode : result);
}
