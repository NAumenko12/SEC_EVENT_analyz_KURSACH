#pragma once
#include <stdexcept>
#include <string>

using namespace std;

class ParseError : public runtime_error{
public:
    explicit ParseError(const string& message) : runtime_error(message){}
};
