#pragma once
#include <string>

using namespace std;

class DbConfig{
private:
    string host;
    string port;
    string name;
    string user;
    string password;
    string ReadEnv(const char* key, const string& fallback) const;
    string Quote(const string& value) const;

public:
    DbConfig();
    string ConnInfo() const;
};
