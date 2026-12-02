// Performance measurements for the thesis: what Double Ratchet costs when there are many users.
//
// Prints one CSV block per experiment (experiment,param,metric,value). Everything runs in one
// process with in-memory stores, so the numbers are pure protocol + crypto cost, no network.
//
//   ./build/bench/protocol_bench > bench.csv
//
// E1  key generation (identity + signed prekey + N one-time prekeys)
// E2  X3DH: Alice processing Bob's bundle, Bob processing the first (type 3) message
// E3  encrypt/decrypt time and ciphertext overhead vs message size,
//     one direction (symmetric ratchet only) and ping-pong (DH ratchet on every message)
// E4  one message to a group of N: pairwise Double Ratchet fan-out vs Sender Keys
// E5  decrypting after k skipped messages (out of order delivery), and the 2000 limit
// E6  size of the stored session record (per pair, so per user it grows with the contacts)

#include "core/message_cipher.h"
#include "core/session_establisher.h"
#include "core/protocol_store_context.h"
#include "core/signal_exception.h"
#include "core/key_generation_service.h"
#include "core/keybundle_adapter.h"
#include "core/store/in_memory_session_store.h"
#include "core/store/in_memory_identity_store.h"
#include "core/store/in_memory_prekey_store.h"
#include "crypto/signal_context_manager.h"

#include "group_cipher.h"
#include "group_session_builder.h"
#include "protocol.h"

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <map>
#include <memory>
#include <string>
#include <vector>

namespace {

using Clock = std::chrono::steady_clock;

double microsSince(Clock::time_point start)
{
    return std::chrono::duration<double, std::micro>(Clock::now() - start).count();
}

struct Stats { double median = 0, p95 = 0, mean = 0; };

Stats stats(std::vector<double> samples)
{
    Stats s;
    if (samples.empty()) return s;
    std::sort(samples.begin(), samples.end());
    s.median = samples[samples.size() / 2];
    s.p95 = samples[std::min(samples.size() - 1, samples.size() * 95 / 100)];
    double sum = 0;
    for (double v : samples) sum += v;
    s.mean = sum / samples.size();
    return s;
}

void row(const char *experiment, const std::string &param, const char *metric, double value)
{
    std::printf("%s,%s,%s,%.3f\n", experiment, param.c_str(), metric, value);
    std::fflush(stdout);
}

void rowStats(const char *experiment, const std::string &param, const char *what, const Stats &s)
{
    std::string m = std::string(what);
    row(experiment, param, (m + "_median_us").c_str(), s.median);
    row(experiment, param, (m + "_p95_us").c_str(), s.p95);
}

signal_context *ctx()
{
    static bool ok = SignalContextManager::instance().initialize();
    (void)ok;
    return SignalContextManager::instance().rawContext();
}

Bytes randomBytes(size_t n, uint32_t seed)
{
    Bytes out(n);
    for (size_t i = 0; i < n; ++i) { seed = seed * 1103515245u + 12345u; out[i] = uint8_t(seed >> 16); }
    return out;
}

// ---------------------------------------------------------------- in-memory sender key store
// The app itself doesn't do groups yet; this is only here to compare against Sender Keys.
class SenderKeyStore
{
public:
    signal_protocol_sender_key_store toSignalStore()
    {
        signal_protocol_sender_key_store s {};
        s.store_sender_key = &SenderKeyStore::store;
        s.load_sender_key = &SenderKeyStore::load;
        s.destroy_func = nullptr;
        s.user_data = this;
        return s;
    }
private:
    static std::string key(const signal_protocol_sender_key_name *n)
    {
        return std::string(n->group_id, n->group_id_len) + "/" +
               std::string(n->sender.name, n->sender.name_len) + "/" + std::to_string(n->sender.device_id);
    }
    static int store(const signal_protocol_sender_key_name *n, uint8_t *record, size_t len,
                     uint8_t *, size_t, void *self)
    {
        static_cast<SenderKeyStore *>(self)->m_records[key(n)] = Bytes(record, record + len);
        return 0;
    }
    static int load(signal_buffer **record, signal_buffer **user_record,
                    const signal_protocol_sender_key_name *n, void *self)
    {
        auto &records = static_cast<SenderKeyStore *>(self)->m_records;
        auto it = records.find(key(n));
        if (it == records.end()) return 0;
        *record = signal_buffer_create(it->second.data(), it->second.size());
        if (user_record) *user_record = nullptr;
        return 1;
    }
    std::map<std::string, Bytes> m_records;
};

// ---------------------------------------------------------------- one participant
struct Party
{
    std::string name;
    GeneratedIdentity identity;
    InMemorySessionStore sessions;
    InMemoryPreKeyStore preKeys;
    SenderKeyStore senderKeys;
    std::unique_ptr<InMemoryIdentityStore> identities;
    std::unique_ptr<ProtocolStoreContext> stores;
    std::unique_ptr<MessageCipher> cipher;
    RegisterKeysPayload uploaded;

    Party(std::string partyName, KeyGenerationService &generator, unsigned int preKeyCount)
        : name(std::move(partyName)), identity(generator.generateNewIdentity(preKeyCount))
    {
        identities = std::make_unique<InMemoryIdentityStore>(identity.identityKeyPair.get(), identity.registrationId);
        stores = std::make_unique<ProtocolStoreContext>(ctx(), sessions, *identities, &preKeys);
        stores->savePreKeys(identity);
        signal_protocol_sender_key_store sk = senderKeys.toSignalStore();
        signal_protocol_store_context_set_sender_key_store(stores->get(), &sk);
        cipher = std::make_unique<MessageCipher>(ctx(), *stores);
        uploaded = KeyBundleAdapter::toRegisterPayload(identity);
    }

    // What the server would hand out: the signed prekey plus one-time prekey #index.
    SignalPtr<session_pre_key_bundle> bundle(size_t oneTimeIndex) const
    {
        PreKeyBundlePayload p;
        p.registrationId = uploaded.registrationId;
        p.identityKey = uploaded.identityKeyPublic;
        p.signedPreKey = uploaded.signedPreKey;
        if (oneTimeIndex < uploaded.oneTimePreKeys.size()) p.oneTimePreKey = uploaded.oneTimePreKeys[oneTimeIndex];
        return KeyBundleAdapter::toSessionPreKeyBundle(p, ctx());
    }

    void startSessionWith(const Party &other, size_t oneTimeIndex)
    {
        SessionEstablisher establisher(ctx(), *stores);
        auto b = other.bundle(oneTimeIndex);
        establisher.establishSession(other.name, 1, b.get());
    }

    size_t sessionRecordSize(const std::string &peer)
    {
        signal_protocol_session_store s = sessions.toSignalStore();
        signal_protocol_address a {peer.c_str(), peer.size(), 1};
        signal_buffer *record = nullptr, *user = nullptr;
        if (s.load_session_func(&record, &user, &a, s.user_data) != 1) return 0;
        size_t len = signal_buffer_len(record);
        signal_buffer_free(record);
        if (user) signal_buffer_free(user);
        return len;
    }
};

// Alice and Bob with a session already set up and the first (type 3) message delivered.
struct Pair
{
    KeyGenerationService generator {ctx()};
    Party alice {"alice", generator, 5};
    Party bob {"bob", generator, 5};
    Pair()
    {
        alice.startSessionWith(bob, 0);
        bob.cipher->decrypt("alice", 1, alice.cipher->encrypt("bob", 1, randomBytes(16, 1)));
        alice.cipher->decrypt("bob", 1, bob.cipher->encrypt("alice", 1, randomBytes(16, 2)));
    }
};

// ---------------------------------------------------------------- E1
void keyGeneration()
{
    KeyGenerationService generator(ctx());
    for (unsigned int count : {1u, 10u, 100u, 500u})
    {
        std::vector<double> t;
        for (int i = 0; i < 15; ++i)
        {
            auto start = Clock::now();
            GeneratedIdentity id = generator.generateNewIdentity(count);
            t.push_back(microsSince(start));
        }
        rowStats("E1_keygen", std::to_string(count), "identity_with_prekeys", stats(t));
    }
    // Size of what goes to the server on registration.
    GeneratedIdentity id = generator.generateNewIdentity(100);
    RegisterKeysPayload p = KeyBundleAdapter::toRegisterPayload(id);
    size_t bytes = p.identityKeyPublic.size() + p.signedPreKey.publicKey.size() + p.signedPreKey.signature.size();
    for (auto &k : p.oneTimePreKeys) bytes += k.publicKey.size();
    row("E1_keygen", "100", "register_payload_base64_bytes", double(bytes));
}

// ---------------------------------------------------------------- E2
void x3dh()
{
    KeyGenerationService generator(ctx());
    const int rounds = 100;
    Party bob("bob", generator, rounds + 1);

    std::vector<double> aliceWithOtk, aliceWithoutOtk, bobFirst, plainFirstDecrypt;
    for (int i = 0; i < rounds; ++i)
    {
        Party alice("alice" + std::to_string(i), generator, 1);
        auto b = bob.bundle(size_t(i));
        auto start = Clock::now();
        SessionEstablisher(ctx(), *alice.stores).establishSession("bob", 1, b.get());
        aliceWithOtk.push_back(microsSince(start));

        EncryptedMessage first = alice.cipher->encrypt("bob", 1, randomBytes(64, i));
        start = Clock::now();
        bob.cipher->decrypt(alice.name, 1, first);
        bobFirst.push_back(microsSince(start));

        // The same thing without a one-time prekey (server ran out of them).
        auto noOtk = bob.bundle(size_t(-1));
        start = Clock::now();
        SessionEstablisher(ctx(), *alice.stores).establishSession("bob-no-otk", 1, noOtk.get());
        aliceWithoutOtk.push_back(microsSince(start));

        // For comparison: decrypting an ordinary message in an existing session.
        EncryptedMessage reply = bob.cipher->encrypt(alice.name, 1, randomBytes(64, i + 7));
        start = Clock::now();
        alice.cipher->decrypt("bob", 1, reply);
        plainFirstDecrypt.push_back(microsSince(start));
    }
    rowStats("E2_x3dh", "initiator", "process_bundle_with_otk", stats(aliceWithOtk));
    rowStats("E2_x3dh", "initiator", "process_bundle_without_otk", stats(aliceWithoutOtk));
    rowStats("E2_x3dh", "responder", "decrypt_prekey_message", stats(bobFirst));
    rowStats("E2_x3dh", "initiator", "decrypt_first_reply", stats(plainFirstDecrypt));
}

// ---------------------------------------------------------------- E3
void messageSizes()
{
    for (size_t size : {16u, 256u, 1024u, 4096u, 16384u, 65536u})
    {
        const std::string p = std::to_string(size);
        // One direction: only the symmetric (KDF chain) ratchet moves.
        {
            Pair pair;
            std::vector<double> enc, dec;
            size_t overhead = 0;
            const int n = size >= 16384 ? 200 : 1000;
            for (int i = 0; i < n; ++i)
            {
                Bytes plain = randomBytes(size, uint32_t(i));
                auto start = Clock::now();
                EncryptedMessage m = pair.alice.cipher->encrypt("bob", 1, plain);
                enc.push_back(microsSince(start));
                overhead = m.body.size() - plain.size();
                start = Clock::now();
                pair.bob.cipher->decrypt("alice", 1, m);
                dec.push_back(microsSince(start));
            }
            rowStats("E3_one_way", p, "encrypt", stats(enc));
            rowStats("E3_one_way", p, "decrypt", stats(dec));
            row("E3_one_way", p, "overhead_bytes_type2", double(overhead));
            row("E3_one_way", p, "throughput_MBps",
                double(size) / (stats(enc).median + stats(dec).median));
        }
        // Ping-pong: every message starts a new DH ratchet step.
        {
            Pair pair;
            std::vector<double> enc, dec;
            for (int i = 0; i < 300; ++i)
            {
                Party &from = (i % 2) ? pair.bob : pair.alice;
                Party &to = (i % 2) ? pair.alice : pair.bob;
                Bytes plain = randomBytes(size, uint32_t(i));
                auto start = Clock::now();
                EncryptedMessage m = from.cipher->encrypt(to.name, 1, plain);
                enc.push_back(microsSince(start));
                start = Clock::now();
                to.cipher->decrypt(from.name, 1, m);
                dec.push_back(microsSince(start));
            }
            rowStats("E3_ping_pong", p, "encrypt", stats(enc));
            rowStats("E3_ping_pong", p, "decrypt", stats(dec));
        }
    }
    // Overhead of the very first (type 3) message, which carries the X3DH header.
    KeyGenerationService generator(ctx());
    Party alice("alice", generator, 1), bob("bob", generator, 1);
    alice.startSessionWith(bob, 0);
    Bytes plain = randomBytes(1024, 3);
    EncryptedMessage first = alice.cipher->encrypt("bob", 1, plain);
    row("E3_one_way", "1024", "overhead_bytes_type3", double(first.body.size() - plain.size()));
}

// ---------------------------------------------------------------- E4
void groupFanOut()
{
    const size_t messageSize = 1024;
    for (int n : {2, 4, 8, 16, 32, 64, 128})
    {
        const std::string p = std::to_string(n);
        KeyGenerationService generator(ctx());
        Party sender("sender", generator, 1);
        std::vector<std::unique_ptr<Party>> members;
        std::vector<double> setup;
        for (int i = 0; i < n; ++i)
        {
            members.push_back(std::make_unique<Party>("m" + std::to_string(i), generator, 1));
            auto start = Clock::now();
            sender.startSessionWith(*members.back(), 0);
            setup.push_back(microsSince(start));
            // One message there and a reply back: until the initiator hears from the other
            // side, libsignal keeps sending type 3 (with the X3DH header) messages.
            members.back()->cipher->decrypt("sender", 1,
                sender.cipher->encrypt(members.back()->name, 1, randomBytes(8, i)));
            sender.cipher->decrypt(members.back()->name, 1,
                members.back()->cipher->encrypt("sender", 1, randomBytes(8, i + 1000)));
        }
        double setupTotal = 0;
        for (double v : setup) setupTotal += v;
        row("E4_pairwise", p, "setup_all_sessions_us", setupTotal);

        // Pairwise Double Ratchet: encrypt the same message N times.
        std::vector<double> sendTimes;
        size_t bytes = 0;
        for (int round = 0; round < 20; ++round)
        {
            Bytes plain = randomBytes(messageSize, uint32_t(round));
            bytes = 0;
            auto start = Clock::now();
            for (auto &m : members) bytes += sender.cipher->encrypt(m->name, 1, plain).body.size();
            sendTimes.push_back(microsSince(start));
        }
        row("E4_pairwise", p, "send_to_group_median_us", stats(sendTimes).median);
        row("E4_pairwise", p, "upload_bytes", double(bytes));

        size_t sessionBytes = 0;
        for (auto &m : members) sessionBytes += sender.sessionRecordSize(m->name);
        row("E4_pairwise", p, "sender_session_store_bytes", double(sessionBytes));

        // Sender Keys: one distribution message per member (sent over the pairwise sessions),
        // then every group message is encrypted once.
        const std::string groupId = "group";
        signal_protocol_sender_key_name name {groupId.c_str(), groupId.size(), {"sender", 6, 1}};
        group_session_builder *builder = nullptr;
        group_session_builder_create(&builder, sender.stores->get(), ctx());
        sender_key_distribution_message *distribution = nullptr;
        auto start = Clock::now();
        group_session_builder_create_session(builder, &distribution, &name);
        signal_buffer *serialized = ciphertext_message_get_serialized((ciphertext_message *)distribution);
        Bytes dist(signal_buffer_data(serialized), signal_buffer_data(serialized) + signal_buffer_len(serialized));
        size_t distBytes = 0;
        for (auto &m : members) distBytes += sender.cipher->encrypt(m->name, 1, dist).body.size();
        double distTime = microsSince(start);
        row("E4_sender_keys", p, "distribution_us", distTime);
        row("E4_sender_keys", p, "distribution_upload_bytes", double(distBytes));

        // Members install the sender key (done once).
        for (auto &m : members)
        {
            group_session_builder *mb = nullptr;
            group_session_builder_create(&mb, m->stores->get(), ctx());
            sender_key_distribution_message *received = nullptr;
            sender_key_distribution_message_deserialize(&received, dist.data(), dist.size(), ctx());
            group_session_builder_process_session(mb, &name, received);
            SIGNAL_UNREF(received);
            group_session_builder_free(mb);
        }

        group_cipher *gc = nullptr;
        group_cipher_create(&gc, sender.stores->get(), &name, ctx());
        std::vector<double> groupSend;
        size_t groupBytes = 0;
        ciphertext_message *last = nullptr;
        for (int round = 0; round < 20; ++round)
        {
            Bytes plain = randomBytes(messageSize, uint32_t(round));
            ciphertext_message *encrypted = nullptr;
            start = Clock::now();
            group_cipher_encrypt(gc, plain.data(), plain.size(), &encrypted);
            groupSend.push_back(microsSince(start));
            groupBytes = signal_buffer_len(ciphertext_message_get_serialized(encrypted)) * size_t(n);
            if (last) SIGNAL_UNREF(last);
            last = encrypted;
        }
        row("E4_sender_keys", p, "send_to_group_median_us", stats(groupSend).median);
        // The server fans the same ciphertext out to N members.
        row("E4_sender_keys", p, "upload_bytes", double(groupBytes / size_t(n)));
        row("E4_sender_keys", p, "delivered_bytes_total", double(groupBytes));

        // Sanity check: one member decrypts the last group message.
        group_cipher *mc = nullptr;
        group_cipher_create(&mc, members.front()->stores->get(), &name, ctx());
        signal_buffer *s = ciphertext_message_get_serialized(last);
        sender_key_message *received = nullptr;
        sender_key_message_deserialize(&received, signal_buffer_data(s), signal_buffer_len(s), ctx());
        signal_buffer *plain = nullptr;
        // Members got the key after round 0, so skipping 19 iterations is part of the check.
        int rc = group_cipher_decrypt(mc, received, nullptr, &plain);
        row("E4_sender_keys", p, "member_decrypt_ok", rc == 0 ? 1.0 : 0.0);
        if (plain) signal_buffer_free(plain);
        SIGNAL_UNREF(received);
        group_cipher_free(mc);
        SIGNAL_UNREF(last);
        group_cipher_free(gc);
        SIGNAL_UNREF(distribution);
        group_session_builder_free(builder);
    }
}

// ---------------------------------------------------------------- E5
void skippedMessages()
{
    for (int k : {0, 10, 100, 500, 1000, 1999})
    {
        Pair pair;
        std::vector<EncryptedMessage> sent;
        for (int i = 0; i <= k; ++i) sent.push_back(pair.alice.cipher->encrypt("bob", 1, randomBytes(64, i)));
        auto start = Clock::now();
        pair.bob.cipher->decrypt("alice", 1, sent.back());
        const std::string p = std::to_string(k);
        row("E5_skipped", p, "decrypt_newest_us", microsSince(start));
        row("E5_skipped", p, "session_record_bytes", double(pair.bob.sessionRecordSize("alice")));
        if (k > 0)
        {
            // The skipped ones still decrypt from the stored message keys.
            start = Clock::now();
            pair.bob.cipher->decrypt("alice", 1, sent.front());
            row("E5_skipped", p, "decrypt_stored_key_us", microsSince(start));
        }
    }
    // Over the limit: libsignal refuses to jump more than 2000 messages ahead.
    Pair pair;
    std::vector<EncryptedMessage> sent;
    for (int i = 0; i <= 2001; ++i) sent.push_back(pair.alice.cipher->encrypt("bob", 1, randomBytes(16, i)));
    int code = 0;
    try { pair.bob.cipher->decrypt("alice", 1, sent.back()); }
    catch (const SignalException &e) { code = e.code(); }
    row("E5_skipped", "2001", "error_code", double(code));
}

// ---------------------------------------------------------------- E6
void sessionRecord()
{
    KeyGenerationService generator(ctx());
    Party alice("alice", generator, 1), bob("bob", generator, 1);
    alice.startSessionWith(bob, 0);
    row("E6_record", "after_x3dh", "initiator_bytes", double(alice.sessionRecordSize("bob")));
    bob.cipher->decrypt("alice", 1, alice.cipher->encrypt("bob", 1, randomBytes(16, 1)));
    row("E6_record", "after_first_message", "responder_bytes", double(bob.sessionRecordSize("alice")));
    for (int i = 0; i < 100; ++i)
    {
        Party &from = (i % 2) ? bob : alice;
        Party &to = (i % 2) ? alice : bob;
        to.cipher->decrypt(from.name, 1, from.cipher->encrypt(to.name, 1, randomBytes(16, i)));
    }
    row("E6_record", "after_100_ping_pong", "initiator_bytes", double(alice.sessionRecordSize("bob")));
}

} // namespace

int main(int argc, char **argv)
{
    std::printf("experiment,param,metric,value\n");
    const std::string only = argc > 1 ? argv[1] : "";
    auto want = [&](const char *name) { return only.empty() || only == name; };
    if (want("E1")) keyGeneration();
    if (want("E2")) x3dh();
    if (want("E3")) messageSizes();
    if (want("E4")) groupFanOut();
    if (want("E5")) skippedMessages();
    if (want("E6")) sessionRecord();
    return 0;
}
