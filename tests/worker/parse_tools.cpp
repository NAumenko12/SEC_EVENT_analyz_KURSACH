#include "parse_tools.h"
#include <filesystem>

ParseResult ParseWith(const LogParser& parser, const string& path){
    ParseResult result(int32_t(filesystem::file_size(path)));
    parser.Parse(path, result);
    return result;
}

int CountRule(const vector<NewFinding>& findings, uint32_t ruleId){
    int count = 0;
    for (size_t i = 0; i < findings.size(); ++i){
        count += findings[i].RuleId() == ruleId ? 1 : 0;
    }
    return count;
}

string TwoDigits(int value){
    return (value < 10 ? "0" : "") + to_string(value);
}
