#include "event.h"

Event::Event(long long lineNumber, const string& type, const string& occurredAt)
    : id(0), lineNumber(lineNumber), moment(0), type(type), occurredAt(occurredAt), severity("info"),
      sourcePort(-1), destinationPort(-1), truncated(false){}

void Event::SetId(uint32_t id){
    this->id = id;
}

void Event::SetMoment(long long micros){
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

void Event::SetHost(const string& hostname, const string& process){
    this->hostname = hostname;
    this->process = process;
}

void Event::SetUsername(const string& username){
    this->username = username;
}

void Event::SetMessage(const string& message){
    this->message = message;
}

void Event::SetRaw(const string& raw){
    this->raw = raw;
}

void Event::SetDetail(const string& name, const string& value){
    details[name] = value;
}

uint32_t Event::Id() const{
    return id;
}

long long Event::LineNumber() const{
    return lineNumber;
}

long long Event::Moment() const{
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

const string& Event::Hostname() const{
    return hostname;
}

const string& Event::Username() const{
    return username;
}

const string& Event::Process() const{
    return process;
}

const string& Event::Message() const{
    return message;
}

const string& Event::Raw() const{
    return raw;
}

string Event::Detail(const string& name) const{
    auto detail = details.find(name);
    if (detail == details.end()){
        return "";
    }
    return detail->second;
}
