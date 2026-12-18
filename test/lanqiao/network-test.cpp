#include <iostream>
#include <yaml-cpp/yaml.h>
#include "jamidht/jamiaccount_config.h"
using jami::JamiAccountConfig;
#define TEST(x) if(!(x)){std::cerr<<"FAILED line "<<__LINE__<<std::endl;return 1;}
bool matchesPreset(const JamiAccountConfig& c){
    const auto m=c.toMap();
    return m.at("Account.hostname")==jami::DHT_DEFAULT_BOOTSTRAP && m.at("Account.peerDiscovery")=="true"
        && m.at("Account.proxyEnabled")=="false" && m.at("TURN.enable")=="true"
        && m.at("TURN.server")==jami::DEFAULT_TURN_SERVER && m.at("TURN.realm")==jami::DEFAULT_TURN_REALM
        && m.at("TURN.username")==jami::DEFAULT_TURN_USERNAME && m.at("TURN.password")==jami::privateRelayPassword()
        && !m.at("TURN.password").empty() && !c.accountPublish;
}
int main(){
    JamiAccountConfig a;
    TEST(matchesPreset(a));
    auto map=a.toMap();
    JamiAccountConfig b;
    b.fromMap(map);
    TEST(matchesPreset(b));
    JamiAccountConfig legacy;
    legacy.unserialize(YAML::Load("hostname: bootstrap.jami.net\nturnServer: turn.jami.net\nproxyEnabled: true\nAccount.peerDiscovery: false\n"));
    TEST(matchesPreset(legacy));
    YAML::Emitter out;
    legacy.serialize(out);
    TEST(std::string(out.c_str()).find(jami::privateRelayPassword())==std::string::npos);
    JamiAccountConfig other;
    other.unserialize(YAML::Load("hostname: other.example\nturnServer: relay.example\nproxyEnabled: true\n"));
    TEST(other.hostname=="other.example" && other.turnServer=="relay.example" && other.turnServerPwd.empty() && other.proxyEnabled);
    map["TURN.server"]="relay.example";
    map["Account.peerDiscovery"]="false";
    map["Account.proxyEnabled"]="true";
    b.fromMap(map);
    TEST(b.turnServerPwd.empty());
    YAML::Emitter saved;
    b.serialize(saved);
    JamiAccountConfig again;
    again.unserialize(YAML::Load(saved.c_str()));
    TEST(again.turnServer=="relay.example" && again.turnServerPwd.empty() && !again.dhtPeerDiscovery && again.proxyEnabled);
    std::cout<<"PASS: new template, template round trip, old default upgrade, no credential in default YAML, custom server, isolation, manual changes after restart"<<std::endl;
}
