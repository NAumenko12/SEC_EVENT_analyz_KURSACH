#pragma once
#include "auth_command.h"

using namespace std;

class LoginCommand : public AuthCommand{
public:
    explicit LoginCommand(const Crypto& crypto);
    void Execute(ApiContext& context) const override;
};
