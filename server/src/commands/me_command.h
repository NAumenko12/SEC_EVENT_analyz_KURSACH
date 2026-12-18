#pragma once
#include "api_command.h"
#include "json/json_mapper.h"

using namespace std;

// GET /api/auth/me, кто вошёл по сохранённому токену
class MeCommand : public ApiCommand{
private:
    JsonMapper mapper;

public:
    void Execute(ApiContext& context) const override;
};
