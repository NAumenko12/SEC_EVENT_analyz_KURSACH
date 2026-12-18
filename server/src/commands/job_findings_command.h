#pragma once
#include "job_command.h"

using namespace std;

// GET /api/jobs/N/findings, находки для отчёта
class JobFindingsCommand : public JobCommand{
protected:
    void Run(ApiContext& context, const Job& job) const override;
};
