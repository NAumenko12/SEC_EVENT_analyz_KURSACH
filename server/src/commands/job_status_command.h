#pragma once
#include "job_command.h"

using namespace std;

// GET /api/jobs/N, состояние задания, его опрашивает сайт
class JobStatusCommand : public JobCommand{
protected:
    void Run(ApiContext& context, const Job& job) const override;
};
