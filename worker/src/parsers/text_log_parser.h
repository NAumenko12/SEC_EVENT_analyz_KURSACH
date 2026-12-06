#pragma once
#include "log_parser.h"

using namespace std;

class TextLogParser : public LogParser{
protected:
    static string CleanIp(const string& text);
    static int CleanPort(const string& text);
    virtual void ParseLine(const string& line, long long lineNumber, ParseResult& result) const = 0;

public:
    void Parse(const string& path, ParseResult& result) const override;
};
