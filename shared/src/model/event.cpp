#include "event.h"

Event::Event(uint32_t lineNumber, const string& type, const string& occurredAt)
    : lineNumber(lineNumber), moment(0), type(type), occurredAt(occurredAt), severity("info"),
      sourcePort(-1), destinationPort(-1), truncated(false){}

void Event::SetMoment(int64_t micros){
    moment = micros;
}

void Event::SetSeverity(const string& severity){
    this->severity = severity;
}

void Event::SetOutcome(const string& outcome){
    this->outcome = outcome;
}

void Event::SetSource(const string& ip, int port){
    sourceIp = ip;
    sourcePort = port;
}

void Event::SetDestination(const string& ip, int port){
    destinationIp = ip;
    destinationPort = port;
}

void Event::SetProtocol(const string& protocol, bool truncated){
    this->protocol = protocol;
    this->truncated = truncated;
}

void Event::SetUsername(const string& username){
    this->username = username;
}

void Event::SetMessage(const string& message){
    this->message = message;
}

void Event::SetDetail(const string& name, const string& value){
    details[name] = value;
}

uint32_t Event::LineNumber() const{
    return lineNumber;
}

int64_t Event::Moment() const{
    return moment;
}

const string& Event::Type() const{
    return type;
}

const string& Event::OccurredAt() const{
    return occurredAt;
}

const string& Event::Severity() const{
    return severity;
}

const string& Event::Outcome() const{
    return outcome;
}

const string& Event::SourceIp() const{
    return sourceIp;
}

const string& Event::DestinationIp() const{
    return destinationIp;
}

int Event::SourcePort() const{
    return sourcePort;
}

int Event::DestinationPort() const{
    return destinationPort;
}

const string& Event::Protocol() const{
    return protocol;
}

bool Event::Truncated() const{
    return truncated;
}

const string& Event::Username() const{
    return username;
}

const string& Event::Message() const{
    return message;
}


string Event::Detail(const string& name) const{
    auto detail = details.find(name);
    if (detail == details.end()){
        return "";
    }
    return detail->second;
}
