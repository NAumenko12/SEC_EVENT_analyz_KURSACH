#pragma once

#include "database/Database.h"

#include <memory>
#include <cstddef>
#include <stdexcept>
#include <string>

using namespace std;

enum class AuthErrorCode {
    invalidInput,
    invalidCredentials,
    unauthorized,
    conflict,
};

class AuthError : public runtime_error {
public:
    AuthError(AuthErrorCode code, const string& message);
    AuthErrorCode code() const noexcept;

private:
    AuthErrorCode code_;
};

class AuthSession {
public:
    string token;
    User user;
};

class AuthService {
public:
    explicit AuthService(shared_ptr<Database> database);
    AuthSession registerUser(const string& username, const string& email, const string& password);
    AuthSession login(const string& login, const string& password);
    User authenticate(const string& token);
    void logout(const string& token);

private:
    const size_t minimumPasswordLength = 15;
    const size_t maximumPasswordLength = 128;
    const long long sessionLifetimeSeconds = 7 * 24 * 60 * 60;
    bool isAllowedUsernameCharacter(unsigned char character);
    void validateUsername(const string& username);
    void validateEmail(const string& email);
    string normalizeEmail(string email);
    void validatePassword(const string& password);
    string hashPassword(const string& password) const;
    string createToken() const;
    string hashToken(const string& token) const;
    AuthSession createSessionFor(const User& user);
    shared_ptr<Database> database_;
    string dummyPasswordHash_;
};
