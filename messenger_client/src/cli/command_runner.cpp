#include "cli/command_runner.h"
#include "app/i18n.h"
#include <QCoreApplication>
#include <QDateTime>
#include <QTimer>
#include <cstdio>

namespace {
    const QString kEndOfInput = QStringLiteral("\x01eof");
    QString g_owner; // whose log this is: the username goes on every line
}

CommandRunner::CommandRunner(ChatEngine &engine, bool labMode, QObject *parent)
    : QObject(parent), m_engine(engine), m_labMode(labMode)
{
    g_owner = engine.username();
}

void CommandRunner::printLine(const QString &tag, const QString &text)
{
    const QString line = QStringLiteral("%1 %2 [%3] %4\n")
        .arg(QDateTime::currentDateTime().toString("HH:mm:ss.zzz"), g_owner, tag, text);
    std::fputs(line.toUtf8().constData(), stdout);
    std::fflush(stdout); // output often goes to a file - flush right away
}

void CommandRunner::printHelp(bool labMode)
{
    printLine(QStringLiteral("help"), I18n::t("/chat <ім'я> — обрати співрозмовника; рядок без '/' — "
                                              "повідомлення йому; /wait <мс>; /quit",
                                              "/chat <name> - pick who to talk to; any line without '/' is "
                                              "sent to them; /wait <ms>; /quit"));
    if (labMode)
    {
        printLine(QStringLiteral("help"), I18n::t("лабораторні: /replay | /tamper <текст> | /reorder <т1> | <т2> | <т3>",
                                                  "lab: /replay | /tamper <text> | /reorder <t1> | <t2> | <t3>"));
    }
}

void CommandRunner::enqueueLine(const QString &line)
{
    m_queue.enqueue(line);
    processNext();
}

void CommandRunner::enqueueEndOfInput()
{
    m_queue.enqueue(kEndOfInput);
    processNext();
}

void CommandRunner::start()
{
    m_started = true;
    processNext();
}

void CommandRunner::processNext()
{
    if (!m_started || m_busy || m_queue.isEmpty())
    {
        return;
    }
    m_busy = true;
    execute(m_queue.dequeue());
}

void CommandRunner::finished(bool)
{
    m_busy = false;
    // Run the next command on the next loop turn, so incoming frames get handled in between.
    QTimer::singleShot(0, this, &CommandRunner::processNext);
}

void CommandRunner::execute(const QString &rawLine)
{
    if (rawLine == kEndOfInput)
    {
        printLine(QStringLiteral("exit"), I18n::t("кінець вводу", "end of input"));
        QCoreApplication::quit();
        return;
    }

    const QString line = rawLine.trimmed();
    if (line.isEmpty() || line.startsWith('#'))
    {
        finished(true);
        return;
    }
    if (!line.startsWith('/'))
    {
        if (m_peer.isEmpty())
        {
            printLine(QStringLiteral("error"), I18n::t("спершу оберіть співрозмовника: /chat <ім'я>",
                                                       "pick someone first: /chat <name>"));
            finished(false);
            return;
        }
        m_engine.sendText(m_peer, line, [this](bool ok) { finished(ok); });
        return;
    }

    const int space = line.indexOf(' ');
    const QString command = space < 0 ? line : line.left(space);
    const QString argument = space < 0 ? QString() : line.mid(space + 1).trimmed();

    if (command == QLatin1String("/quit"))
    {
        printLine(QStringLiteral("exit"), I18n::t("до побачення", "bye"));
        QCoreApplication::quit();
        return;
    }
    if (command == QLatin1String("/help"))
    {
        printHelp(m_labMode);
        finished(true);
        return;
    }
    if (command == QLatin1String("/chat"))
    {
        if (argument.isEmpty())
        {
            printLine(QStringLiteral("error"), I18n::t("потрібне ім'я: /chat <ім'я>", "a name is needed: /chat <name>"));
            finished(false);
            return;
        }
        m_peer = argument;
        printLine(QStringLiteral("chat"), I18n::t("співрозмовник: %1", "talking to: %1").arg(m_peer));
        finished(true);
        return;
    }
    if (command == QLatin1String("/wait"))
    {
        bool ok = false;
        const int ms = argument.toInt(&ok);
        if (!ok || ms < 0)
        {
            printLine(QStringLiteral("error"), I18n::t("/wait <мілісекунди>", "/wait <milliseconds>"));
            finished(false);
            return;
        }
        QTimer::singleShot(ms, this, [this]() { finished(true); });
        return;
    }

    const bool isLabCommand = command == QLatin1String("/replay") || command == QLatin1String("/tamper")
                              || command == QLatin1String("/reorder");
    if (isLabCommand && !m_labMode)
    {
        printLine(QStringLiteral("error"), I18n::t("лабораторні команди доступні лише з ключем --lab",
                                                   "lab commands need the --lab flag"));
        finished(false);
        return;
    }
    if (isLabCommand && command != QLatin1String("/replay") && m_peer.isEmpty())
    {
        printLine(QStringLiteral("error"), I18n::t("спершу оберіть співрозмовника: /chat <ім'я>",
                                                   "pick someone first: /chat <name>"));
        finished(false);
        return;
    }
    if (command == QLatin1String("/replay"))
    {
        m_engine.labReplayLast([this](bool ok) { finished(ok); });
        return;
    }
    if (command == QLatin1String("/tamper"))
    {
        m_engine.labSendTampered(m_peer, argument.isEmpty() ? I18n::t("змінене повідомлення", "tampered message") : argument,
                                 [this](bool ok) { finished(ok); });
        return;
    }
    if (command == QLatin1String("/reorder"))
    {
        QStringList texts;
        for (const QString &part : argument.split('|'))
        {
            if (!part.trimmed().isEmpty())
            {
                texts << part.trimmed();
            }
        }
        if (texts.size() < 2)
        {
            printLine(QStringLiteral("error"), I18n::t("/reorder <т1> | <т2> [| <т3> ...]", "/reorder <t1> | <t2> [| <t3> ...]"));
            finished(false);
            return;
        }
        m_engine.labSendReordered(m_peer, texts, [this](bool ok) { finished(ok); });
        return;
    }

    printLine(QStringLiteral("error"), I18n::t("невідома команда %1, /help — довідка",
                                               "unknown command %1, try /help").arg(command));
    finished(false);
}
