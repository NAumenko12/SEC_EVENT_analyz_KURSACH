#pragma once
#include "job_command.h"

using namespace std;

class JobFindingsCommand : public JobCommand{
protected:
    void Run(ApiContext& context, const Job& job) const override;
};
