#pragma once
#include <cstdint>
#include <string>

using namespace std;

class Finding{
private:
    uint32_t id;
    string title;
    string severity;
    string description;
    string recommendation;
    string sourceIp;
    string firstSeen;
    string lastSeen;
    long long relatedEvents;

public:
    Finding(uint32_t id, const string& title, const string& severity, const string& description);
    void SetRecommendation(const string& recommendation);
    void SetSourceIp(const string& sourceIp);
    void SetPeriod(const string& firstSeen, const string& lastSeen);
    void SetRelatedEvents(long long count);
    uint32_t Id() const;
    const string& Title() const;
    const string& Severity() const;
    const string& Description() const;
    const string& Recommendation() const;
    const string& SourceIp() const;
    const string& FirstSeen() const;
    const string& LastSeen() const;
    long long RelatedEvents() const;
};
