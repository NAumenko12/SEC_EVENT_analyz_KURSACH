#pragma once
#include "log_parser.h"

using namespace std;

class TextLogParser : public LogParser{
private:
    size_t maxLineLength;

protected:
    string CleanIp(const string& text) const;
    int CleanPort(const string& text) const;
    virtual void ParseLine(const string& line, uint32_t lineNumber, ParseResult& result) const = 0;

public:
    explicit TextLogParser(size_t maxLineLength);
    void Parse(const string& path, ParseResult& result) const override;
};
