#pragma once
#include "api_command.h"

using namespace std;

// GET /api/health, проверка что сервер жив
class HealthCommand : public ApiCommand{
public:
    void Execute(ApiContext& context) const override;
};
