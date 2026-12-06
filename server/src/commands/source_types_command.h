#pragma once
#include "api_command.h"
#include "json/json_mapper.h"

using namespace std;

class SourceTypesCommand : public ApiCommand{
private:
    JsonMapper mapper;

public:
    void Execute(ApiContext& context) const override;
};
