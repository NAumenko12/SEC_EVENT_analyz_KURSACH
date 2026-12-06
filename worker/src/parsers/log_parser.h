#pragma once
#include <string>
#include "parse_result.h"

using namespace std;

class LogParser{
public:
    virtual ~LogParser(){}
    virtual void Parse(const string& path, ParseResult& result) const = 0;
};
