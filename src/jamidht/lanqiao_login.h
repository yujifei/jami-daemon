// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include "lanqiao_access.h"
#include "accountarchive.h"
#include <argon2.h>
#include <array>
#include <stdexcept>

namespace jami::lq {
inline bool validName(const std::string& name)
{
    return name.size() >= 3 && name.size() <= 32
        && name.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789-") == std::string::npos;
}

inline std::string hexBytes(const uint8_t* bytes, size_t len)
{
    static constexpr char alphabet[] = "0123456789abcdef";
    std::string out;
    for (size_t i = 0; i < len; ++i) {
        out.push_back(alphabet[bytes[i] >> 4]);
        out.push_back(alphabet[bytes[i] & 15]);
    }
    return out;
}

// Fixed cost and two separate outputs. Only the authentication half goes to the directory.
struct LoginKeys {
    std::vector<uint8_t> encryption = std::vector<uint8_t>(32);
    std::array<uint8_t,32> auth {};
    ~LoginKeys()
    {
        gnutls_memset(encryption.data(),0,encryption.size());
        gnutls_memset(auth.data(),0,auth.size());
    }
    void derive(const std::string& name, const std::string& password, const std::string& salt)
    {
        if (!validName(name) || password.size() < 12 || password.size() > 128 ||
            !std::all_of(password.begin(), password.end(), [](unsigned char c){return c>=33 && c<=126;})
            || salt.size()!=32 || salt.find_first_not_of("0123456789abcdef")!=std::string::npos)
            throw std::invalid_argument("Invalid login parameters");
        auto context = "lanqiao-vault-v1:" + name + ":" + salt;
        std::array<uint8_t,64> bytes {};
        if (argon2id_hash_raw(3,65536,1,password.data(),password.size(),context.data(),context.size(),
                              bytes.data(),bytes.size()) != ARGON2_OK)
            throw std::runtime_error("Key derivation failed");
        std::copy_n(bytes.begin(),32,encryption.begin());
        std::copy_n(bytes.begin()+32,32,auth.begin());
        gnutls_memset(bytes.data(),0,bytes.size());
    }
};

inline bool saveLogin(AccountArchive& archive,const std::string& name,const std::string& password)
{
    if (!archive.id.first || !archive.id.second || !archive.ca_key || archive.eth_key.size()!=32)
        return false;
    // Build a minimal account identity. No device keys, credentials, contacts or swarm state.
    AccountArchive identity;
    identity.id=archive.id;
    identity.ca_key=archive.ca_key;
    identity.eth_key=archive.eth_key;
    identity.revoked=archive.revoked;
    std::array<uint8_t,16> rnd {};
    if (gnutls_rnd(GNUTLS_RND_RANDOM,rnd.data(),rnd.size())!=0)
        return false;
    auto salt=hexBytes(rnd.data(),rnd.size());
    LoginKeys keys;
    keys.derive(name,password,salt);
    auto verifier=hexBytes(keys.auth.data(),keys.auth.size());
    auto plain=identity.serialize();
    auto encrypted=dht::crypto::aesEncrypt(reinterpret_cast<const uint8_t*>(plain.data()),plain.size(),keys.encryption);
    gnutls_memset(plain.data(),0,plain.size());
    if (encrypted.size()>60000)
        return false;
    auto blob=base64::encode(encrypted);
    auto nonce=post("/challenge",Json::Value(Json::objectValue))["nonce"].asString();
    if (nonce.size()!=64) return false;
    Json::Value doc;
    doc["name"]=name;
    doc["nonce"]=nonce;
    doc["salt"]=salt;
    doc["verifier"]=verifier;
    doc["blob"]=blob;
    auto msg="lanqiao-vault-v1:"+name+":"+nonce+":"+salt+":"+verifier+":"+digest(blob);
    doc["signature"]=base64::encode(archive.id.first->sign(msg));
    return post("/vault/save",doc).get("success",false).asBool();
}

inline AccountArchive loadLogin(const std::string& name,const std::string& password)
{
    if (!validName(name)) throw std::invalid_argument("Invalid login");
    Json::Value doc;
    doc["name"]=name;
    auto challenge=post("/vault/start",doc);
    auto nonce=challenge["nonce"].asString();
    if (nonce.size()!=64) throw std::runtime_error("Directory unavailable");
    LoginKeys keys;
    keys.derive(name,password,challenge["salt"].asString());
    auto input="lanqiao-login-v1:"+name+":"+nonce;
    std::array<uint8_t,32> mac {};
    if (gnutls_hmac_fast(GNUTLS_MAC_SHA256,keys.auth.data(),keys.auth.size(),input.data(),input.size(),mac.data())!=0)
        throw std::runtime_error("Login failed");
    doc["nonce"]=nonce;
    doc["proof"]=hexBytes(mac.data(),mac.size());
    auto data=post("/vault/open",doc);
    auto blob=base64::decode(data["blob"].asString());
    if (blob.size()<1024 || blob.size()>60000) throw std::runtime_error("Login failed");
    auto plain=dht::crypto::aesDecrypt(blob,keys.encryption);
    AccountArchive archive(plain);
    gnutls_memset(plain.data(),0,plain.size());
    auto addr=data["addr"].asString();
    if (!archive.id.first || !archive.id.second || !archive.ca_key || archive.eth_key.size()!=32
        || archive.id.first->getPublicKey().getId().toString()!=addr || archive.id.second->getId().toString()!=addr
        || !archive.id.second->isCA() || !archive.config.empty() || !archive.contacts.empty()
        || !archive.conversations.empty() || !archive.conversationsRequests.empty())
        throw std::runtime_error("Invalid account identity");
    return archive;
}
} // namespace jami::lq
