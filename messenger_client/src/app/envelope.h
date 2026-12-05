#pragma once
#include <QString>
#include <QStringList>
#include <optional>
#include "crypto/types.h"

// What actually gets encrypted: a small JSON envelope around the text.
//   direct:  {"v":1,"text":"Hi Bob"}
//   group:   {"v":1,"text":"Hi all","group":{"id":"…","name":"Diploma","members":["alice","bob","carol"]}}
// The group lives inside the ciphertext, so the server never learns that it exists.

struct GroupInfo
{
    QString id;           // uuid of the group
    QString name;         // shown in the chat list
    QStringList members;  // all members, the sender included
    QString owner {};     // who created it: the only one who may remove people

    bool operator==(const GroupInfo &other) const
    {
        return id == other.id && name == other.name && members == other.members && owner == other.owner;
    }
};

// A change of the member list carried by a message (a message with an event has an empty text).
//   Add:    `members` were added; group.members is the list after that
//   Remove: the owner removed `members`; group.members is the list before that
//   Leave:  the sender left (members = [sender]); group.members is the list before that
struct GroupEvent
{
    enum class Type { Add, Remove, Leave };
    Type type = Type::Add;
    QStringList members;

    bool operator==(const GroupEvent &other) const { return type == other.type && members == other.members; }
};

struct Envelope
{
    QString text;
    std::optional<GroupInfo> group;  // empty -> a normal one-to-one message
    std::optional<GroupEvent> event {}; // only with a group: a membership change
};

namespace EnvelopeCodec
{
    constexpr int kVersion = 1;

    // Envelope -> UTF-8 JSON bytes. Direct messages have no "group" key at all.
    Bytes encode(const Envelope &envelope);

    // UTF-8 bytes -> Envelope. Not JSON / no "v" -> old format (whole thing is the text).
    // "v" present but broken -> throws ProtocolFormatError.
    Envelope decode(const Bytes &plaintext);
}