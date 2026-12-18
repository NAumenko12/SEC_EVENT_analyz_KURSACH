#pragma once
#include <string>

using namespace std;

// параметры подключения к PostgreSQL из переменных окружения
class DbConfig{
private:
    string host;
    string port;
    string name;
    string user;
    string password;
    string Quote(const string& value) const;

public:
    DbConfig();
    string ConnInfo() const;
};
