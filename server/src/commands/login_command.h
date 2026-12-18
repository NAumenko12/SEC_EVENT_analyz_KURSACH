#pragma once
#include "auth_command.h"

using namespace std;

// POST /api/auth/login, вход по имени или почте
class LoginCommand : public AuthCommand{
public:
    explicit LoginCommand(const Crypto& crypto);
    void Execute(ApiContext& context) const override;
};
