#pragma once
#include <string>

using namespace std;

class EnvReader{
public:
    string Text(const char* key) const;
    int Number(const char* key, int max) const;
};
