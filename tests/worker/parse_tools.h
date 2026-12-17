#pragma once
#include <string>
#include <vector>
#include "model/new_finding.h"
#include "parsers/log_parser.h"
#include "parsers/parse_result.h"

using namespace std;

ParseResult ParseWith(const LogParser& parser, const string& path);
int CountRule(const vector<NewFinding>& findings, uint32_t ruleId);
string TwoDigits(int value);
