#pragma once
#include "api_command.h"
#include "json/json_mapper.h"
#include "model/job.h"

using namespace std;

class JobCommand : public ApiCommand{
protected:
    JsonMapper mapper;
    virtual void Run(ApiContext& context, const Job& job) const = 0;

public:
    void Execute(ApiContext& context) const override;
};
