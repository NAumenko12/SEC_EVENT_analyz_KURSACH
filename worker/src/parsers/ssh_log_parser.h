#pragma once
#include <regex>
#include "text_log_parser.h"

using namespace std;

class SshLogParser : public TextLogParser{
private:
    regex header;
    regex failedLogin;
    regex acceptedLogin;
    regex invalidUser;
    regex sudoCommand;
    long long ReadTime(const smatch& match) const;
    bool ReadLogin(const string& text, Event& event) const;
    bool ReadSudo(const string& text, Event& event) const;

protected:
    void ParseLine(const string& line, long long lineNumber, ParseResult& result) const override;

public:
    SshLogParser();
};
