#pragma once
#include "api_command.h"
#include "json/json_mapper.h"
#include "model/job.h"

using namespace std;

// общий родитель команд про одно задание, проверка владельца написана здесь один раз
class JobCommand : public ApiCommand{
protected:
    JsonMapper mapper;
    virtual void Run(ApiContext& context, const Job& job) const = 0;

public:
    void Execute(ApiContext& context) const override;
};
