#pragma once
#include <string>
#include "api_command.h"
#include "auth/crypto.h"
#include "auth/user_validator.h"
#include "json/json_mapper.h"

using namespace std;

// общий родитель регистрации и входа
class AuthCommand : public ApiCommand{
protected:
    const Crypto& crypto;
    UserValidator validator;
    JsonMapper mapper;
    string TextField(const json& body, const string& name) const;
    void SendSession(ApiContext& context, const User& user, int status) const;

public:
    explicit AuthCommand(const Crypto& crypto);
};
