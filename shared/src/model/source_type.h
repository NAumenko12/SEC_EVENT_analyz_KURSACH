#pragma once
#include <string>

using namespace std;

// тип файла, который можно загрузить
class SourceType{
private:
    string code;
    string name;
    string description;

public:
    SourceType(const string& code, const string& name, const string& description);
    const string& Code() const;
    const string& Name() const;
    const string& Description() const;
};
