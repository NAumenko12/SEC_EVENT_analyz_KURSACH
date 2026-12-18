#pragma once
#include <cstdint>
#include <string>
#include <vector>

using namespace std;

// новая находка от правила, ещё не сохранённая в базу
class NewFinding{
private:
    uint32_t ruleId;
    string description;
    string sourceIp;
    string destinationIp;
    vector<uint32_t> lines;  // номера строк связанных событий для finding_events

public:
    NewFinding(uint32_t ruleId, const string& description);
    void SetAddresses(const string& sourceIp, const string& destinationIp);
    void AddLine(uint32_t lineNumber);
    uint32_t RuleId() const;
    const string& Description() const;
    const string& SourceIp() const;
    const string& DestinationIp() const;
    const vector<uint32_t>& Lines() const;
};
