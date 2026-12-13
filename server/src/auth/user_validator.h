#pragma once
#include <string>

using namespace std;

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
