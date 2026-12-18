#include "text_log_parser.h"
#include <arpa/inet.h>
#include <fstream>
#include "parse_error.h"

TextLogParser::TextLogParser(size_t maxLineLength) : maxLineLength(maxLineLength){}

string TextLogParser::CleanIp(const string& text) const{
    unsigned char buffer[16];
    // оставляем только правильные адреса IPv4 или IPv6
    bool isIp = inet_pton(AF_INET, text.c_str(), buffer) == 1 || inet_pton(AF_INET6, text.c_str(), buffer) == 1;
    return isIp ? text : "";
}

int TextLogParser::CleanPort(const string& text) const{
    if (text.empty() || text.size() > 5){
        return -1;
    }
    int port = stoi(text);
    return port <= 65535 ? port : -1;
}

void TextLogParser::Parse(const string& path, ParseResult& result) const{
    ifstream in(path, ios::binary);
    if (!in){
        throw ParseError("Не удалось открыть загруженный файл");
    }
    string line;
    uint32_t lineNumber = 0;
    while (getline(in, line)){
        ++lineNumber;
        if (!line.empty() && line.back() == '\r'){
            line.pop_back();
        }
        if (line.empty()){
            continue;
        }
        result.CountRecord(int32_t(in.tellg()));
        // слишком длинные строки пропускаем, наследник разбирает только одну строку
        if (line.size() <= maxLineLength){
            ParseLine(line, lineNumber, result);
        }
    }
}
