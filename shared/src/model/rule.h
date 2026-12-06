#pragma once
#include <cstdint>
#include <string>

using namespace std;

class Rule{
private:
    uint32_t id;
    string code;
    int threshold;
    int windowSeconds;

public:
    Rule(uint32_t id, const string& code, int threshold, int windowSeconds);
    uint32_t Id() const;
    const string& Code() const;
    int Threshold() const;
    int WindowSeconds() const;
    bool HasWindow() const;
};
