#pragma once
#include <regex>
#include "json.hpp"
#include "text_log_parser.h"
#include "time_text.h"

using namespace std;
using json = nlohmann::json;

// разбор eve.json Suricata, берём только записи alert
class SuricataParser : public TextLogParser{
private:
    TimeText timeText;
    regex time;
    bool ReadTime(const string& text, int64_t& moment) const;
    string Text(const json& row, const string& key) const;
    int Port(const json& row, const string& key) const;
    string Protocol(const string& text) const;
    string Severity(int level) const;

protected:
    void ParseLine(const string& text, uint32_t lineNumber, ParseResult& result) const override;

public:
    SuricataParser();
};
