#pragma once

#include "logs/EventParser.h"
#include <json/json.h>
#include <regex>
#include <stdexcept>

using namespace std;

class SuricataReadError : public runtime_error {
public:
    using runtime_error::runtime_error;
};

class SuricataParser : public EventParser {
public:
    optional<NormalizedEvent> parseLine(string_view line, uint64_t lineNumber) const override;

private:
    const regex timestampPattern_{R"(^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?(?:Z|([+-])(\d{2}):?(\d{2}))?$)"};
    chrono::system_clock::time_point parseTime(const string& value) const;
    optional<string> readIp(const Json::Value& value) const;
    optional<uint16_t> readPort(const Json::Value& value) const;
};
