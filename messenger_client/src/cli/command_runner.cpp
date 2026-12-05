#include "cli/command_runner.h"
#include <stdexcept>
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
    printLine(QStringLiteral("help"), I18n::t("групи: /newgroup <назва> <учасник> ... | /group <назва> | /add <учасник> ... | "
                                              "/remove <учасник> (лише творець) | /leave",
                                              "groups: /newgroup <name> <member> ... | /group <name> | /add <member> ... | "
                                              "/remove <member> (owner only) | /leave"));
    if (labMode)
    {
        printLine(QStringLiteral("help"), I18n::t("лабораторні: /replay | /tamper <текст> | /reorder <т1> | <т2> | <т3>",
                                                  "lab: /replay | /tamper <text> | /reorder <t1> | <t2> | <t3>"));
        printLine(QStringLiteral("help"), I18n::t("лабораторні (групи): /forgegroup <id> <назва> <a,b,c> | <текст> | "
                                                  "/forgeremove <учасник>",
                                                  "lab (groups): /forgegroup <id> <name> <a,b,c> | <text> | "
                                                  "/forgeremove <member>"));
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
        if (!m_groupId.isEmpty())
        {
            m_engine.sendGroupText(m_groupId, line, [this](bool ok) { finished(ok); });
            return;
        }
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
        m_groupId.clear();
        printLine(QStringLiteral("chat"), I18n::t("співрозмовник: %1", "talking to: %1").arg(m_peer));
        finished(true);
        return;
    }
    if (command == QLatin1String("/newgroup"))
    {
        // /newgroup <name> <member> [<member> ...]   (the name is one word)
        QStringList words = argument.split(' ', Qt::SkipEmptyParts);
        if (words.size() < 2)
        {
            printLine(QStringLiteral("error"), I18n::t("/newgroup <назва> <учасник> [<учасник> ...]",
                                                       "/newgroup <name> <member> [<member> ...]"));
            finished(false);
            return;
        }
        const QString name = words.takeFirst();
        try
        {
            m_groupId = m_engine.createGroup(name, words).id;
        }
        catch (const std::invalid_argument &)
        {
            printLine(QStringLiteral("error"), I18n::t("у групі має бути хтось, крім вас", "a group needs someone besides you"));
            finished(false);
            return;
        }
        printLine(QStringLiteral("chat"), I18n::t("група: %1", "group: %1").arg(name));
        finished(true);
        return;
    }
    if (command == QLatin1String("/group"))
    {
        // /group <name> - write into a group we already know (created by us or by someone else)
        for (const GroupInfo &group : m_engine.groups())
        {
            if (group.name == argument)
            {
                m_groupId = group.id;
                printLine(QStringLiteral("chat"), I18n::t("група: %1", "group: %1").arg(group.name));
                finished(true);
                return;
            }
        }
        printLine(QStringLiteral("error"), I18n::t("невідома група: %1", "unknown group: %1").arg(argument));
        finished(false);
        return;
    }
    if (command == QLatin1String("/add"))
    {
        // /add <member> [<member> ...] - add people to the current group (after /newgroup or /group)
        const QStringList names = argument.split(' ', Qt::SkipEmptyParts);
        if (m_groupId.isEmpty() || names.isEmpty())
        {
            printLine(QStringLiteral("error"), I18n::t("/add <учасник> [<учасник> ...] (після /newgroup або /group)",
                                                       "/add <member> [<member> ...] (after /newgroup or /group)"));
            finished(false);
            return;
        }
        if (!m_engine.addGroupMembers(m_groupId, names))
        {
            printLine(QStringLiteral("error"), I18n::t("ніхто з них не новий у групі", "nobody of them is new in the group"));
            finished(false);
            return;
        }
        finished(true);
        return;
    }
    if (command == QLatin1String("/remove") || command == QLatin1String("/leave")
        || (command == QLatin1String("/forgeremove") && m_labMode))
    {
        // /remove <member> (the owner only) | /leave | lab: /forgeremove <member> - in the current group
        const bool needsName = command != QLatin1String("/leave");
        if (m_groupId.isEmpty() || (needsName && argument.isEmpty()))
        {
            printLine(QStringLiteral("error"), I18n::t("%1 — у поточній групі (після /newgroup або /group)",
                                                       "%1 works in the current group (after /newgroup or /group)")
                                                   .arg(needsName ? command + QStringLiteral(" <учасник>") : command));
            finished(false);
            return;
        }
        if (command == QLatin1String("/forgeremove"))
        {
            m_engine.labForgeRemove(m_groupId, argument, [this](bool ok) { finished(ok); });
            return;
        }
        const bool ok = command == QLatin1String("/leave") ? m_engine.leaveGroup(m_groupId)
                                                           : m_engine.removeGroupMember(m_groupId, argument);
        if (!ok)
        {
            printLine(QStringLiteral("error"), command == QLatin1String("/leave")
                                                   ? I18n::t("ви вже не в цій групі", "you're not in this group")
                                                   : I18n::t("видаляти може лише творець групи, і лише її учасників",
                                                             "only the group's owner removes, and only its members"));
        }
        finished(ok);
        return;
    }
    if (command == QLatin1String("/forgegroup") && m_labMode)
    {
        // /forgegroup <id> <name> <member,member,...> | <text>   (lab: sent to the current /chat peer)
        const QStringList parts = argument.split('|');
        const QStringList words = parts.value(0).split(' ', Qt::SkipEmptyParts);
        if (parts.size() != 2 || words.size() != 3 || m_peer.isEmpty())
        {
            printLine(QStringLiteral("error"), QStringLiteral("/forgegroup <id> <name> <a,b,c> | <text>  (after /chat)"));
            finished(false);
            return;
        }
        const GroupInfo forged {words[0], words[1], words[2].split(',', Qt::SkipEmptyParts)};
        m_engine.labSendForgedGroup(m_peer, forged, parts[1].trimmed(), [this](bool ok) { finished(ok); });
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
