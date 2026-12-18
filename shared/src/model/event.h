#pragma once
#include <cstdint>
#include <map>
#include <string>

using namespace std;

// одно событие из файла, строка журнала или сетевой пакет
class Event{
private:
    uint32_t lineNumber;
    int64_t moment;  // время в микросекундах, по нему считается окно в правилах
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
    string username;
    string message;
    map<string, string> details;  // доп. поля для правил, например path, status, syn

public:
    Event(uint32_t lineNumber, const string& type, const string& occurredAt);
    void SetMoment(int64_t micros);
    void SetSeverity(const string& severity);
    void SetOutcome(const string& outcome);
    void SetSource(const string& ip, int port);
    void SetDestination(const string& ip, int port);
    void SetProtocol(const string& protocol, bool truncated);
    void SetUsername(const string& username);
    void SetMessage(const string& message);
    void SetDetail(const string& name, const string& value);
    uint32_t LineNumber() const;
    int64_t Moment() const;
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
    const string& Username() const;
    const string& Message() const;
    string Detail(const string& name) const;
};
