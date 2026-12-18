#include "suricata_parser.h"
#include <cctype>

SuricataParser::SuricataParser()
    : TextLogParser(20 * 1024 * 1024), time(R"(^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?(?:Z|([+-])(\d{2}):?(\d{2}))?$)"){}

bool SuricataParser::ReadTime(const string& text, int64_t& moment) const{
    smatch match;
    if (text.size() > 40 || !regex_match(text, match, time)){
        return false;
    }
    int month = stoi(match[2].str());
    int day = stoi(match[3].str());
    int hour = stoi(match[4].str());
    int minute = stoi(match[5].str());
    int second = stoi(match[6].str());
    if (month < 1 || month > 12 || day < 1 || day > 31 || hour > 23 || minute > 59 || second > 60){
        return false;
    }
    int64_t seconds = timeText.Seconds(stoi(match[1].str()), month, day, hour, minute, second);
    if (match[8].matched){
        int32_t offset = stoi(match[9].str()) * 3600 + stoi(match[10].str()) * 60;
        seconds += match[8].str() == "+" ? -offset : offset;
    }
    string fraction = (match[7].str() + "000000").substr(0, 6);
    moment = seconds * 1000000 + stoi(fraction);
    return true;
}

string SuricataParser::Text(const json& row, const string& key) const{
    auto found = row.find(key);
    if (found == row.end() || !found->is_string()){
        return "";
    }
    string text = found->get<string>();
    return text.substr(0, text.find('\0'));
}

int SuricataParser::Port(const json& row, const string& key) const{
    auto found = row.find(key);
    if (found == row.end() || !found->is_number_unsigned() || found->get<uint64_t>() > 65535){
        return -1;
    }
    return int(found->get<uint64_t>());
}

string SuricataParser::Protocol(const string& text) const{
    string protocol;
    for (char curChar : text){
        protocol += char(tolower((unsigned char)curChar));
    }
    if (protocol == "tcp" || protocol == "udp" || protocol == "icmp" || protocol == "ipv6-icmp"){
        return protocol;
    }
    return "";
}

string SuricataParser::Severity(int level) const{
    // уровень Suricata 1 самый опасный, переводим в наши уровни важности
    if (level == 1){
        return "critical";
    }
    if (level == 2){
        return "high";
    }
    return level == 3 ? "medium" : "low";
}

void SuricataParser::ParseLine(const string& text, uint32_t lineNumber, ParseResult& result) const{
    // false значит битая строка не бросает исключение, а просто пропускается
    json row = json::parse(text, nullptr, false);
    if (!row.is_object() || Text(row, "event_type") != "alert"){
        return;
    }
    auto alert = row.find("alert");
    int64_t moment = 0;
    if (alert == row.end() || !alert->is_object() || !ReadTime(Text(row, "timestamp"), moment)){
        return;
    }
    auto level = alert->find("severity");
    string signature = Text(*alert, "signature");
    if (level == alert->end() || !level->is_number_integer() || signature.empty()){
        return;
    }
    Event event(lineNumber, "ids_alert", timeText.Iso(moment));
    event.SetMoment(moment);
    event.SetSeverity(Severity(level->get<int>()));
    event.SetSource(CleanIp(Text(row, "src_ip")), Port(row, "src_port"));
    event.SetDestination(CleanIp(Text(row, "dest_ip")), Port(row, "dest_port"));
    event.SetProtocol(Protocol(Text(row, "proto")), false);
    event.SetDetail("signature", signature);
    event.SetDetail("alert_severity", to_string(level->get<int>()));
    event.SetMessage(signature);
    result.AddEvent(event);
}
