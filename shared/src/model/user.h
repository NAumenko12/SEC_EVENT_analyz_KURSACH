#pragma once
#include <cstdint>
#include <string>

using namespace std;

// пользователь, хеш пароля нужен только для проверки при входе
class User{
private:
    uint32_t id;
    string username;
    string email;
    string role;
    string passwordHash;

public:
    User();
    User(uint32_t id, const string& username, const string& email, const string& role);
    void SetPasswordHash(const string& hash);
    uint32_t Id() const;
    const string& Username() const;
    const string& Email() const;
    const string& Role() const;
    const string& PasswordHash() const;
};
