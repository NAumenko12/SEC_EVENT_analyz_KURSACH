#pragma once
#include <cstdint>
#include <string>

using namespace std;

// находка для отчёта, как её читает сайт
class Finding{
private:
    uint32_t number;
    string title;
    string severity;
    string description;
    string recommendation;
    string sourceIp;
    string firstSeen;
    string lastSeen;
    uint32_t relatedEvents;

public:
    Finding(uint32_t number, const string& title, const string& severity, const string& description);
    void SetRecommendation(const string& recommendation);
    void SetSourceIp(const string& sourceIp);
    void SetPeriod(const string& firstSeen, const string& lastSeen);
    void SetRelatedEvents(uint32_t count);
    uint32_t Number() const;
    const string& Title() const;
    const string& Severity() const;
    const string& Description() const;
    const string& Recommendation() const;
    const string& SourceIp() const;
    const string& FirstSeen() const;
    const string& LastSeen() const;
    uint32_t RelatedEvents() const;
};
