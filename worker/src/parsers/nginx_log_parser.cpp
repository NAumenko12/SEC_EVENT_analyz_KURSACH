#include "nginx_log_parser.h"

NginxLogParser::NginxLogParser()
    : TextLogParser(8192), line(R"re(^(\S+) \S+ \S+ \[(\d{2})/([A-Z][a-z]{2})/(\d{4}):(\d{2}):(\d{2}):(\d{2}) ([+-])(\d{2})(\d{2})\] "([^"]*)" (\d{3}) .*$)re"),
      request(R"(^([A-Z]{3,10}) (\S+) HTTP/[0-9.]+$)"){}

int64_t NginxLogParser::ReadTime(const smatch& match) const{
    int64_t seconds = timeText.Seconds(stoi(match[4].str()), timeText.MonthNumber(match[3].str()), stoi(match[2].str()), stoi(match[5].str()), stoi(match[6].str()), stoi(match[7].str()));
    int32_t offset = stoi(match[9].str()) * 3600 + stoi(match[10].str()) * 60;
    // переводим время с часовым поясом в UTC
    if (match[8].str() == "+"){
        seconds -= offset;
    } else {
        seconds += offset;
    }
    return seconds * 1000000;
}

string NginxLogParser::CleanPath(const string& target) const{
    // путь без параметров и в нижнем регистре, чтобы правила сравнивали одинаково
    string path = target.substr(0, target.find_first_of("?#"));
    for (char& curChar : path){
        if (curChar >= 'A' && curChar <= 'Z'){
            curChar = char(curChar - 'A' + 'a');
        }
    }
    return path;
}

void NginxLogParser::ParseLine(const string& text, uint32_t lineNumber, ParseResult& result) const{
    smatch match;
    if (!regex_match(text, match, line) || timeText.MonthNumber(match[3].str()) == 0){
        return;
    }
    int64_t moment = ReadTime(match);
    int status = stoi(match[12].str());
    string requestText = match[11].str();
    Event event(lineNumber, "web_request", timeText.Iso(moment));
    event.SetMoment(moment);
    event.SetSource(CleanIp(match[1].str()), -1);
    event.SetOutcome(status < 400 ? "success" : "failure");
    event.SetDetail("status", to_string(status));
    smatch parts;
    if (regex_match(requestText, parts, request)){
        event.SetDetail("method", parts[1].str());
        event.SetDetail("path", CleanPath(parts[2].str()));
        event.SetMessage(parts[1].str() + " " + parts[2].str() + " → " + to_string(status));
    } else {
        event.SetMessage("Некорректный запрос → " + to_string(status));
    }
    result.AddEvent(event);
}
