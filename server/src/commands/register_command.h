#pragma once
#include "auth_command.h"

using namespace std;

class RegisterCommand : public AuthCommand{
public:
    explicit RegisterCommand(const Crypto& crypto);
    void Execute(ApiContext& context) const override;
};
