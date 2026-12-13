#include "finding.h"

Finding::Finding(uint32_t number, const string& title, const string& severity, const string& description)
    : number(number), title(title), severity(severity), description(description), relatedEvents(0){}

void Finding::SetRecommendation(const string& recommendation){
    this->recommendation = recommendation;
}

void Finding::SetSourceIp(const string& sourceIp){
    this->sourceIp = sourceIp;
}

void Finding::SetPeriod(const string& firstSeen, const string& lastSeen){
    this->firstSeen = firstSeen;
    this->lastSeen = lastSeen;
}

void Finding::SetRelatedEvents(uint32_t count){
    relatedEvents = count;
}

uint32_t Finding::Number() const{
    return number;
}

const string& Finding::Title() const{
    return title;
}

const string& Finding::Severity() const{
    return severity;
}

const string& Finding::Description() const{
    return description;
}

const string& Finding::Recommendation() const{
    return recommendation;
}

const string& Finding::SourceIp() const{
    return sourceIp;
}

const string& Finding::FirstSeen() const{
    return firstSeen;
}

const string& Finding::LastSeen() const{
    return lastSeen;
}

uint32_t Finding::RelatedEvents() const{
    return relatedEvents;
}
