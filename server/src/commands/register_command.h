#pragma once
#include "auth_command.h"

using namespace std;

// POST /api/auth/register, регистрация и сразу вход
class RegisterCommand : public AuthCommand{
public:
    explicit RegisterCommand(const Crypto& crypto);
    void Execute(ApiContext& context) const override;
};
