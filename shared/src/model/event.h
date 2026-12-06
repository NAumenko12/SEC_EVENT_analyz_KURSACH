#pragma once
#include <cstdint>
#include <map>
#include <string>

using namespace std;

class Event{
private:
    uint32_t id;
    long long lineNumber;
    long long moment;
    string type;
    string occurredAt;
    string severity;
    string outcome;
    string sourceIp;
    string destinationIp;
    int sourcePort;
    int destinationPort;
    string protocol;
    bool truncated;
    string hostname;
    string username;
    string process;
    string message;
    string raw;
    map<string, string> details;

public:
    Event(long long lineNumber, const string& type, const string& occurredAt);
    void SetId(uint32_t id);
    void SetMoment(long long micros);
    void SetSeverity(const string& severity);
    void SetOutcome(const string& outcome);
    void SetSource(const string& ip, int port);
    void SetDestination(const string& ip, int port);
    void SetProtocol(const string& protocol, bool truncated);
    void SetHost(const string& hostname, const string& process);
    void SetUsername(const string& username);
    void SetMessage(const string& message);
    void SetRaw(const string& raw);
    void SetDetail(const string& name, const string& value);
    uint32_t Id() const;
    long long LineNumber() const;
    long long Moment() const;
    const string& Type() const;
    const string& OccurredAt() const;
    const string& Severity() const;
    const string& Outcome() const;
    const string& SourceIp() const;
    const string& DestinationIp() const;
    int SourcePort() const;
    int DestinationPort() const;
    const string& Protocol() const;
    bool Truncated() const;
    const string& Hostname() const;
    const string& Username() const;
    const string& Process() const;
    const string& Message() const;
    const string& Raw() const;
    string Detail(const string& name) const;
};
