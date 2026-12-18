#pragma once
#include <string>

using namespace std;

// проверка имени, почты и пароля на сервере, сайт проверяет то же только для удобства
class UserValidator{
private:
    bool IsNameChar(char curChar) const;
    string Lower(const string& text) const;

public:
    string Username(const string& username) const;
    string Email(const string& email) const;
    void CheckPassword(const string& password) const;
    string Login(const string& login) const;
};
