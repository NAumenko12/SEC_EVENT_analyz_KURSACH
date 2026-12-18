#pragma once
#include "api_command.h"
#include "json/json_mapper.h"

using namespace std;

// GET /api/jobs, история заданий страницами по 50
class JobListCommand : public ApiCommand{
private:
    JsonMapper mapper;
    int pageSize;

public:
    JobListCommand();
    void Execute(ApiContext& context) const override;
};
