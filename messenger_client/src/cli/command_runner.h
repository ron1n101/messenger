#pragma once
#include <QObject>
#include <QQueue>
#include <QString>
#include "app/chat_engine.h"

// Console front end: reads commands (typed in or redirected from a file),
// runs them strictly one by one and prints ChatEngine's log.
//
//   /chat <name>   - pick who to talk to; any line without "/" is then sent to them
//   /wait <ms>     - pause (used by the scenario scripts)
//   /help, /quit
// Lab commands (only with --lab):
//   /replay                 - deliver the last ciphertext again
//   /tamper <text>          - send a text with one bit of its ciphertext flipped
//   /reorder <t1> | <t2> …  - encrypt in order, send in reverse order
class CommandRunner : public QObject
{
    Q_OBJECT
public:
    CommandRunner(ChatEngine &engine, bool labMode, QObject *parent = nullptr);

    // Called on the main thread for every line read (and once at end of input).
    void enqueueLine(const QString &line);
    void enqueueEndOfInput();

    // The engine is ready (registered and connected) - commands can run now.
    void start();

    static void printLine(const QString &tag, const QString &text);
    static void printHelp(bool labMode);

private:
    void processNext();
    void execute(const QString &line);
    void finished(bool ok);

    ChatEngine &m_engine;
    bool m_labMode;
    bool m_started = false;
    bool m_busy = false;
    QQueue<QString> m_queue;
    QString m_peer;
    QString m_groupId;  // when set, plain lines go to this group instead of m_peer
};
