#pragma once
#include <cstdint>
#include <string>
#include <vector>

using namespace std;

class NewFinding{
private:
    uint32_t ruleId;
    string description;
    string sourceIp;
    string destinationIp;
    vector<long long> lines;

public:
    NewFinding(uint32_t ruleId, const string& description);
    void SetAddresses(const string& sourceIp, const string& destinationIp);
    void AddLine(long long lineNumber);
    uint32_t RuleId() const;
    const string& Description() const;
    const string& SourceIp() const;
    const string& DestinationIp() const;
    const vector<long long>& Lines() const;
};
