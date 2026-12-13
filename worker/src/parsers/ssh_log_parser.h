#pragma once
#include <regex>
#include "text_log_parser.h"
#include "time_text.h"

using namespace std;

class SshLogParser : public TextLogParser{
private:
    TimeText timeText;
    regex header;
    regex failedLogin;
    regex acceptedLogin;
    regex invalidUser;
    regex sudoCommand;
    int64_t ReadTime(const smatch& match) const;
    bool ReadLogin(const string& text, Event& event) const;
    bool ReadSudo(const string& text, Event& event) const;

protected:
    void ParseLine(const string& line, uint32_t lineNumber, ParseResult& result) const override;

public:
    SshLogParser();
};
