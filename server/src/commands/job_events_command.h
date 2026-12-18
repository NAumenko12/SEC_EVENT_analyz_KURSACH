#pragma once
#include "job_command.h"

using namespace std;

// GET /api/jobs/N/events, события задания страницами по 50
class JobEventsCommand : public JobCommand{
private:
    int pageSize;

protected:
    void Run(ApiContext& context, const Job& job) const override;

public:
    JobEventsCommand();
};
