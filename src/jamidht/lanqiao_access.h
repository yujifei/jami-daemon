// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include "lanqiao_directory.h"
#include "base64.h"
#include "json_utils.h"
#include <asio.hpp>
#include <opendht/crypto.h>
#include <opendht/http.h>
#include <gnutls/crypto.h>
#include <unordered_set>
#include <mutex>
#include <chrono>
#include <map>

namespace jami::lq {
using Clock = std::chrono::steady_clock;

inline Json::Value post(const std::string& path, const Json::Value& payload)
{
    Json::Value result;
    try {
        asio::io_context io;
        auto request = std::make_shared<dht::http::Request>(io, std::string(LANQIAO_DIRECTORY_URL) + path);
        request->set_method(restinio::http_method_post());
        request->set_header_field(restinio::http_field_t::authorization, "Bearer " LANQIAO_DIRECTORY_TOKEN);
        request->set_header_field(restinio::http_field_t::content_type, "application/json");
        request->set_body(json::toString(payload));
        request->add_on_done_callback([&](const dht::http::Response& r) {
            if (r.status_code == 200 && r.body.size() < 1024 * 1024) {
                Json::CharReaderBuilder builder;
                std::unique_ptr<Json::CharReader> reader(builder.newCharReader());
                Json::Value doc;
                if (reader->parse(r.body.data(), r.body.data()+r.body.size(), &doc, nullptr) && doc.isObject())
                    result = std::move(doc);
            } else if (r.status_code == 403)
                result["denied"] = true;
            else if (r.status_code == 429)
                result["limited"] = true;
            io.stop();
        });
        request->send();
        io.run_for(std::chrono::seconds(10));
    } catch (...) {}
    return result;
}

inline std::string digest(const std::string& input)
{
    unsigned char out[32];
    if (gnutls_hash_fast(GNUTLS_DIG_SHA256, input.data(), input.size(), out) != 0)
        return {};
    std::string s;
    for (auto c : out) {
        static constexpr char hex[] = "0123456789abcdef";
        s += hex[c >> 4];
        s += hex[c & 15];
    }
    return s;
}

inline bool enroll(const dht::crypto::PrivateKey& key, const std::string& invite)
{
    const auto& pub = key.getPublicKey();
    Json::Value doc;
    const auto addr = pub.getId().toString();
    doc["addr"] = addr;
    doc["invite"] = invite;
    doc["publickey"] = base64::encode(pub.toString());
    doc["signature"] = base64::encode(key.sign("lanqiao-join-v1:" + addr + ":" + digest(invite)));
    return post("/join", doc).get("success", false).asBool();
}

// The signed purpose prevents a background lease renewal from authorizing an invitation.
inline Json::Value deviceRequest(const dht::crypto::PrivateKey& device,
                                 const std::string& receipt,
                                 const std::vector<uint8_t>& signedReceipt,
                                 bool invite,
                                 const std::string& op = {}, const std::string& peer = {},
                                 const std::string& request = {}, const std::string& conversation = {})
{
    auto nonce = post("/challenge", Json::Value(Json::objectValue))["nonce"].asString();
    if (nonce.size() != 64)
        return {};
    Json::Value doc;
    doc["nonce"] = nonce;
    doc["receipt"] = receipt;
    doc["signedReceipt"] = base64::encode(signedReceipt);
    doc["device"] = base64::encode(device.getPublicKey().toString());
    if (!op.empty()) {
        doc["op"] = op;
        doc["peer"] = peer;
        doc["request"] = request;
        doc["conversation"] = conversation;
        auto message = "lanqiao-friend-v1:" + nonce + ":" + digest(receipt) + ":" + op + ":" + peer
                       + ":" + request + ":" + conversation;
        doc["proof"] = base64::encode(device.sign(message));
        return post("/friends", doc);
    }
    const auto purpose = invite ? "lanqiao-invite-v1:" : "lanqiao-device-v1:";
    doc["proof"] = base64::encode(device.sign(purpose + nonce + ":" + digest(receipt)));
    return post(invite ? "/invite" : "/session", doc);
}

struct Relation {
    std::string state, request, conversation, name, created;
};

struct FriendList {
    uint64_t revision {};
    std::map<std::string, Relation> peers;
};

inline FriendList parseFriends(const Json::Value& reply)
{
    FriendList list;
    list.revision = reply["revision"].asUInt64();
    for (const auto& row : reply["friends"]) {
        auto peer = row["peer"].asString();
        Relation r {row["state"].asString(), row["request"].asString(), row["conversation"].asString(),
                    row["name"].asString(), row["created"].asString()};
        auto valid = [](const std::string& s) {
            return s.size() == 40 && s.find_first_not_of("0123456789abcdef") == std::string::npos;
        };
        if (valid(peer) && valid(r.request) && (r.state != "accepted" || valid(r.conversation)))
            list.peers.emplace(peer, std::move(r));
    }
    return list;
}

struct Lease {
    FriendList friends;
    Clock::time_point checked {};
    std::string user, password;
    std::unordered_set<std::string> members;
    Clock::time_point until {};
    bool denied {false};
};
inline std::mutex rosterMutex;
inline std::map<std::string,Lease> roster;

inline Lease authenticate(const dht::crypto::PrivateKey& device, const std::string& receipt,
                          const std::vector<uint8_t>& signedReceipt)
{
    Lease lease;
    try {
        auto reply = deviceRequest(device, receipt, signedReceipt, false);
        lease.denied = reply.get("denied",false).asBool();
        if (!reply["members"].isArray()) return lease;
        for (auto& hash : reply["members"])
            if (hash.isString() && hash.asString().size()==64) lease.members.emplace(hash.asString());
        lease.friends = parseFriends(reply);
        lease.checked = Clock::now();
        lease.user = reply["turnUser"].asString();
        lease.password = reply["turnPassword"].asString();
        if (!lease.user.empty() && !lease.password.empty())
            lease.until = Clock::now() + std::chrono::minutes(5);
    } catch (...) {}
    return lease;
}

inline bool allowed(const std::string& local, const std::string& remote)
{
    const auto id = digest(remote);
    std::lock_guard lock(rosterMutex);
    auto it = roster.find(local);
    return it != roster.end() && it->second.until > Clock::now() && it->second.members.count(id);
}
inline Relation relation(const std::string& local, const std::string& peer)
{
    std::lock_guard lock(rosterMutex);
    auto it = roster.find(local);
    if (it == roster.end() || it->second.until <= Clock::now()
        || it->second.checked + std::chrono::seconds(45) <= Clock::now())
        return {"offline"};
    auto& list = it->second.friends.peers;
    auto p = list.find(peer);
    return p == list.end() ? Relation {"none"} : p->second;
}

inline bool direct(const std::string& account, const std::string& self, const std::string& peer,
                   const std::string& id = {})
{
    if (peer.empty()) return false;
    if (peer == self) return true;
    auto r = relation(account, peer);
    return r.state == "accepted" && (id.empty() || id == r.conversation);
}

inline std::map<std::string, std::string> invitation(const std::string& peer, const Relation& r)
{
    return {{"mode", "0"}, {"id", r.request}, {"from", peer}, {"received", r.created},
            {"title", r.name.empty() ? peer : r.name}, {"friendRequest", "1"}};
}
} // namespace jami::lq
