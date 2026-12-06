#pragma once
#include <filesystem>
#include <map>
#include <string>

using namespace std;

class QueryStore{
private:
    map<string, string> queries;
    string ReadFile(const filesystem::path& path) const;

public:
    explicit QueryStore(const string& directory);
    const string& Get(const string& name) const;
    int Count() const;
};
