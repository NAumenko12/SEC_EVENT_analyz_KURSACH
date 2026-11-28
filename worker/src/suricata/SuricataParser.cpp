#include "SuricataParser.h"

#include <arpa/inet.h>
#include <ctime>
#include <memory>
#include <regex>

using namespace std;

optional<NormalizedEvent> SuricataParser::parseLine(string_view line, uint64_t lineNumber) const {
    if (line.find_first_not_of(" \t\r") == string_view::npos) {
        return nullopt;
    }
    Json::CharReaderBuilder settings;
    Json::CharReaderBuilder::strictMode(&settings.settings_);
    settings["collectComments"] = false;
    settings["stackLimit"] = 64;
    unique_ptr<Json::CharReader> reader(settings.newCharReader());
    Json::Value row;
    string errors;
    const string rowError = "Некорректная запись Suricata в строке " + to_string(lineNumber);
    if (!reader->parse(line.data(), line.data() + line.size(), &row, &errors) ||
        !row.isObject() || !row["event_type"].isString() || !row["timestamp"].isString()) {
        throw SuricataReadError(rowError);
    }
    if (row["event_type"].asString() != "alert") {
        return nullopt;
    }
    const auto& alert = row["alert"];
    if (!alert.isObject() || !alert["severity"].isInt() || !alert["signature"].isString()) {
        throw SuricataReadError(rowError);
    }
    NormalizedEvent event;
    try {
        event.occurredAt = parseTime(row["timestamp"].asString());
    } catch (const SuricataReadError&) {
        throw SuricataReadError(rowError + ": неверное время");
    }
    event.eventType = "ids_alert";
    event.alertSeverity = alert["severity"].asInt();
    event.severity = event.alertSeverity == 1 ? "critical" : event.alertSeverity == 2 ? "medium" : "low";
    event.sourceIp = readIp(row["src_ip"]);
    event.destinationIp = readIp(row["dest_ip"]);
    event.sourcePort = readPort(row["src_port"]);
    event.destinationPort = readPort(row["dest_port"]);
    if (row["proto"].isString()) {
        const string protocol = row["proto"].asString();
        if (protocol == "TCP" || protocol == "UDP" || protocol == "ICMP" || protocol == "IPv6-ICMP") {
            event.protocol = protocol;
        }
    }
    event.message = alert["signature"].asString();
    const auto nul = event.message.find('\0');
    if (nul != string::npos) {
        event.message.erase(nul);
    }
    event.rawEvent = line;
    event.sourceLineNumber = lineNumber;
    return event;
}

optional<string> SuricataParser::readIp(const Json::Value& value) const {
    if (!value.isString()) {
        return nullopt;
    }
    const string address = value.asString();
    if (address.find('\0') != string::npos) {
        return nullopt;
    }
    in_addr ipv4{};
    in6_addr ipv6{};
    char normalized[INET6_ADDRSTRLEN]{};
    if (inet_pton(AF_INET, address.c_str(), &ipv4) == 1 && inet_ntop(AF_INET, &ipv4, normalized, sizeof(normalized))) {
        return string(normalized);
    }
    if (inet_pton(AF_INET6, address.c_str(), &ipv6) == 1 && inet_ntop(AF_INET6, &ipv6, normalized, sizeof(normalized))) {
        return string(normalized);
    }
    return nullopt;
}

optional<uint16_t> SuricataParser::readPort(const Json::Value& value) const {
    if (!value.isUInt() || value.asUInt() > 65535) {
        return nullopt;
    }
    const uint16_t port = value.asUInt();
    return port;
}

chrono::system_clock::time_point SuricataParser::parseTime(const string& value) const {
    smatch parts;
    if (value.size() > 35 || !regex_match(value, parts, timestampPattern_)) {
        throw SuricataReadError("Неверное время");
    }
    tm date{};
    date.tm_year = stoi(parts[1].str()) - 1900;
    date.tm_mon = stoi(parts[2].str()) - 1;
    date.tm_mday = stoi(parts[3].str());
    date.tm_hour = stoi(parts[4].str());
    date.tm_min = stoi(parts[5].str());
    date.tm_sec = stoi(parts[6].str());
    tm normalized = date;
    const time_t seconds = timegm(&normalized);
    if (date.tm_year < 70 || date.tm_year > 200 || date.tm_year != normalized.tm_year ||
        date.tm_mon != normalized.tm_mon || date.tm_mday != normalized.tm_mday ||
        date.tm_hour != normalized.tm_hour || date.tm_min != normalized.tm_min || date.tm_sec != normalized.tm_sec) {
        throw SuricataReadError("Неверное время");
    }
    int offset = 0;
    if (parts[8].matched) {
        const int hours = stoi(parts[9].str());
        const int minutes = stoi(parts[10].str());
        if (hours > 23 || minutes > 59) {
            throw SuricataReadError("Неверная часовая зона");
        }
        offset = (hours * 60 + minutes) * (parts[8].str() == "-" ? -1 : 1);
    }
    const string fraction = (parts[7].str() + "000000").substr(0, 6);
    return chrono::system_clock::from_time_t(seconds - offset * 60) + chrono::microseconds(stoi(fraction));
}
