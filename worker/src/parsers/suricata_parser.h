#pragma once
#include <regex>
#include "json.hpp"
#include "text_log_parser.h"

using namespace std;
using json = nlohmann::json;

class SuricataParser : public TextLogParser{
private:
    regex time;
    bool ReadTime(const string& text, long long& moment) const;
    static string Text(const json& row, const string& key);
    static int Port(const json& row, const string& key);
    static string Protocol(const string& text);
    static string Severity(int level);

protected:
    void ParseLine(const string& text, long long lineNumber, ParseResult& result) const override;

public:
    SuricataParser();
};
