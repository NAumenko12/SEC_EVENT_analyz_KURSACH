#pragma once

#include <chrono>
#include <cstddef>
#include <optional>
#include <string>
#include <vector>

using namespace std;

class DetectionRule {
public:
    long long id;
    string code;
    string severity;
    string name;
    string description;
    int thresholdValue;
    int timeWindowSeconds;
    optional<string> recommendation;
};

class FindingCandidate {
public:
    long long ruleId;
    string severity;
    string title;
    string description;
    optional<string> sourceIp;
    optional<string> destinationIp;
    optional<string> username;
    chrono::system_clock::time_point firstSeen;
    chrono::system_clock::time_point lastSeen;
    optional<string> recommendation;
    vector<size_t> eventIndexes;
};
