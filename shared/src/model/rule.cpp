#include "rule.h"

Rule::Rule(uint32_t id, const string& code, int threshold, int windowSeconds)
    : id(id), code(code), threshold(threshold), windowSeconds(windowSeconds){}

uint32_t Rule::Id() const{
    return id;
}

const string& Rule::Code() const{
    return code;
}

int Rule::Threshold() const{
    return threshold;
}

int Rule::WindowSeconds() const{
    return windowSeconds;
}

bool Rule::HasWindow() const{
    return windowSeconds > 0;
}
