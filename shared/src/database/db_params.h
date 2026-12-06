#pragma once
#include <string>
#include <vector>

using namespace std;

class DbParams{
private:
    vector<string> values;
    vector<bool> nulls;

public:
    void Add(const string& value);
    void Add(long long value);
    void AddNull();
    void AddOptional(const string& value);
    int Count() const;
    vector<const char*> Pointers() const;
};
