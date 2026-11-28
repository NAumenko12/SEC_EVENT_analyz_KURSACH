#pragma once

#include <chrono>
#include <cstdint>
#include <optional>
#include <string>

using namespace std;

class NormalizedEvent {
public:
    chrono::system_clock::time_point occurredAt{};
    string eventType;
    string severity{ "info" };
    optional<string> outcome;
    optional<string> sourceIp;
    optional<string> destinationIp;
    optional<uint16_t> sourcePort;
    optional<uint16_t> destinationPort;
    optional<string> hostname;
    optional<string> username;
    optional<string> processName;
    string message;
    string rawEvent;
    uint64_t sourceLineNumber{};
    bool tcpSyn{};
    string protocol;
    bool captureTruncated{};
    bool icmpEchoRequest{};
    int alertSeverity{};
    // У ICMP port unreachable здесь сохранены адреса и порты исходного UDP.
    optional<string> quotedSourceIp;
    optional<string> quotedDestinationIp;
    optional<uint16_t> quotedSourcePort;
    optional<uint16_t> quotedDestinationPort;
};
