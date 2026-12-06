#pragma once
#include "api_command.h"

using namespace std;

class HealthCommand : public ApiCommand{
public:
    void Execute(ApiContext& context) const override;
};
