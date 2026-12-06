#pragma once
#include <regex>
#include "text_log_parser.h"

using namespace std;

class NginxLogParser : public TextLogParser{
private:
    regex line;
    regex request;
    long long ReadTime(const smatch& match) const;
    string CleanPath(const string& target) const;

protected:
    void ParseLine(const string& text, long long lineNumber, ParseResult& result) const override;

public:
    NginxLogParser();
};
