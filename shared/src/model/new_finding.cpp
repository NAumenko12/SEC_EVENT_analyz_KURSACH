#include "new_finding.h"

NewFinding::NewFinding(uint32_t ruleId, const string& description)
    : ruleId(ruleId), description(description){}

void NewFinding::SetAddresses(const string& sourceIp, const string& destinationIp){
    this->sourceIp = sourceIp;
    this->destinationIp = destinationIp;
}

void NewFinding::AddLine(long long lineNumber){
    lines.push_back(lineNumber);
}

uint32_t NewFinding::RuleId() const{
    return ruleId;
}

const string& NewFinding::Description() const{
    return description;
}

const string& NewFinding::SourceIp() const{
    return sourceIp;
}

const string& NewFinding::DestinationIp() const{
    return destinationIp;
}

const vector<long long>& NewFinding::Lines() const{
    return lines;
}
