#pragma once
#include <regex>
#include "text_log_parser.h"
#include "time_text.h"

using namespace std;

// разбор access.log Nginx, один запрос на строку
class NginxLogParser : public TextLogParser{
private:
    TimeText timeText;
    regex line;
    regex request;
    int64_t ReadTime(const smatch& match) const;
    string CleanPath(const string& target) const;

protected:
    void ParseLine(const string& text, uint32_t lineNumber, ParseResult& result) const override;

public:
    NginxLogParser();
};
