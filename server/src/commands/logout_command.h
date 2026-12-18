#pragma once
#include "api_command.h"

using namespace std;

// POST /api/auth/logout, сессия удаляется из базы
class LogoutCommand : public ApiCommand{
public:
    void Execute(ApiContext& context) const override;
};
