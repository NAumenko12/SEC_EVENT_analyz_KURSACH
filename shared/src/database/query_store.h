#pragma once
#include <filesystem>
#include <map>
#include <string>

using namespace std;

// все запросы SQL из файлов .sql, ключ это путь без расширения, например jobs/create
class QueryStore{
private:
    map<string, string> queries;
    string ReadFile(const filesystem::path& path) const;

public:
    explicit QueryStore(const string& directory);
    const string& Get(const string& name) const;
    int Count() const;
};
