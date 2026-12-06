#include "ssh_log_parser.h"
#include "time_text.h"

SshLogParser::SshLogParser()
    : header(R"(^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})\s+(\S+)\s+([^:\[\s]+)(?:\[\d+\])?:\s+(.*)$)"),
      failedLogin(R"(^Failed \S+ for (invalid user )?(\S+) from (\S+) port (\d+).*$)"),
      acceptedLogin(R"(^Accepted \S+ for (\S+) from (\S+) port (\d+).*$)"),
      invalidUser(R"(^Invalid user (\S*) from (\S+)(?: port (\d+))?.*$)"),
      sudoCommand(R"(^\s*(\S+) : .*COMMAND=(.*)$)"){}

long long SshLogParser::ReadTime(const smatch& match) const{
    int month = TimeText::MonthNumber(match[1].str());
    int year = TimeText::CurrentYear();
    long long seconds = TimeText::Seconds(year, month, stoi(match[2].str()), stoi(match[3].str()), stoi(match[4].str()), stoi(match[5].str()));
    if (seconds > TimeText::Now() + 24 * 3600){
        seconds = TimeText::Seconds(year - 1, month, stoi(match[2].str()), stoi(match[3].str()), stoi(match[4].str()), stoi(match[5].str()));
    }
    return seconds * 1000000;
}

bool SshLogParser::ReadLogin(const string& text, Event& event) const{
    smatch match;
    if (regex_match(text, match, failedLogin)){
        bool isInvalid = match[1].matched;
        event = Event(event.LineNumber(), isInvalid ? "invalid_user_login" : "failed_ssh_login", event.OccurredAt());
        event.SetSeverity(isInvalid ? "high" : "medium");
        event.SetOutcome("failure");
        event.SetUsername(match[2].str());
        event.SetSource(CleanIp(match[3].str()), CleanPort(match[4].str()));
        event.SetMessage(isInvalid ? "Неудачный вход по SSH под несуществующим именем " + match[2].str() : "Неудачный вход по SSH пользователя " + match[2].str());
        return true;
    }
    if (regex_match(text, match, acceptedLogin)){
        event = Event(event.LineNumber(), "successful_ssh_login", event.OccurredAt());
        event.SetOutcome("success");
        event.SetUsername(match[1].str());
        event.SetSource(CleanIp(match[2].str()), CleanPort(match[3].str()));
        event.SetMessage("Успешный вход по SSH пользователя " + match[1].str());
        return true;
    }
    if (regex_match(text, match, invalidUser)){
        event = Event(event.LineNumber(), "invalid_user_login", event.OccurredAt());
        event.SetSeverity("high");
        event.SetOutcome("failure");
        event.SetUsername(match[1].str());
        event.SetSource(CleanIp(match[2].str()), match[3].matched ? CleanPort(match[3].str()) : -1);
        event.SetMessage("Попытка входа под несуществующим именем " + match[1].str());
        return true;
    }
    return false;
}

bool SshLogParser::ReadSudo(const string& text, Event& event) const{
    smatch match;
    if (!regex_match(text, match, sudoCommand)){
        return false;
    }
    event = Event(event.LineNumber(), "sudo_command", event.OccurredAt());
    event.SetSeverity("low");
    event.SetOutcome("success");
    event.SetUsername(match[1].str());
    event.SetMessage("Команда sudo: " + match[2].str());
    return true;
}

void SshLogParser::ParseLine(const string& line, long long lineNumber, ParseResult& result) const{
    smatch match;
    if (!regex_match(line, match, header) || TimeText::MonthNumber(match[1].str()) == 0){
        return;
    }
    long long moment = ReadTime(match);
    string hostname = match[6].str();
    string process = match[7].str();
    string text = match[8].str();
    Event event(lineNumber, "", TimeText::Iso(moment));
    bool isEvent = false;
    if (process == "sshd"){
        isEvent = ReadLogin(text, event);
    } else if (process == "sudo"){
        isEvent = ReadSudo(text, event);
    }
    if (!isEvent){
        return;
    }
    event.SetMoment(moment);
    event.SetHost(hostname, process);
    event.SetRaw(line);
    result.AddEvent(event);
}
