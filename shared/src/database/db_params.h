#pragma once
#include <cstdint>
#include <string>
#include <vector>

using namespace std;

// параметры $1, $2 для подготовленного запроса
class DbParams{
private:
    vector<string> values;
    vector<bool> nulls;

public:
    void Add(const string& value);
    void Add(uint32_t value);
    void AddNull();
    void AddOptional(const string& value);
    int Count() const;
    vector<const char*> Pointers() const;
};
