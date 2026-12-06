#pragma once
#include <string>

using namespace std;

class UserValidator{
private:
    static bool IsNameChar(char curChar);
    static string Lower(const string& text);

public:
    string Username(const string& username) const;
    string Email(const string& email) const;
    void CheckPassword(const string& password) const;
    string Login(const string& login) const;
};
