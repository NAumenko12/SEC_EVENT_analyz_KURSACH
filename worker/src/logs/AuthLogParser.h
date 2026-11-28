#pragma once

#include "EventParser.h"

#include <chrono>
#include <cstdint>
#include <optional>
#include <regex>
#include <string>
#include <string_view>

using namespace std;

class AuthLogParser : public EventParser {
public:
    optional<NormalizedEvent> parseLine(string_view line, uint64_t lineNumber) const override;

private:
    int monthNumber(string_view name) const;
    chrono::system_clock::time_point parseTimestamp(string_view month, int day, int hour, int minute, int second) const;
    uint16_t parsePort(const string& value) const;

    class SyslogRecord {
    public:
        chrono::system_clock::time_point occurredAt;
        string hostname;
        string processName;
        string message;
    };

    const regex syslogPattern_{ R"(^([A-Z][a-z]{2})\s+([0-9]{1,2})\s+([0-9]{2}):([0-9]{2}):([0-9]{2})\s+([^\s]+)\s+([^:\[]+)(?:\[[0-9]+\])?:\s+(.*)$)" };
    const regex failedLoginPattern_{ R"(^Failed\s+\S+\s+for\s+(invalid user\s+)?(\S+)\s+from\s+(\S+)\s+port\s+([0-9]+)(?:\s+.*)?$)" };
    const regex successfulLoginPattern_{ R"(^Accepted\s+\S+\s+for\s+(\S+)\s+from\s+(\S+)\s+port\s+([0-9]+)(?:\s+.*)?$)" };
    const regex invalidUserPattern_{ R"(^Invalid user\s+(\S+)\s+from\s+(\S+)(?:\s+port\s+([0-9]+))?(?:\s+.*)?$)" };
    const regex sudoPattern_{ R"(^([^\s:]+)\s*:\s+.*COMMAND=(.*)$)" };

    optional<SyslogRecord> parseSyslogHeader(string_view line) const;
    optional<NormalizedEvent> parseFailedLogin(const SyslogRecord& record, string_view rawEvent, uint64_t lineNumber) const;
    optional<NormalizedEvent> parseSuccessfulLogin(const SyslogRecord& record, string_view rawEvent, uint64_t lineNumber) const;
    optional<NormalizedEvent> parseInvalidUser(const SyslogRecord& record, string_view rawEvent, uint64_t lineNumber) const;
    optional<NormalizedEvent> parseSudoCommand(const SyslogRecord& record, string_view rawEvent, uint64_t lineNumber) const;
    NormalizedEvent createEvent(const SyslogRecord& record, string_view rawEvent, uint64_t lineNumber) const;
};
