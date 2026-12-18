#include "job_list_command.h"
#include "store/job_store.h"

JobListCommand::JobListCommand() : pageSize(50){}

void JobListCommand::Execute(ApiContext& context) const{
    uint32_t before = context.QueryNumber("before");
    // берём на одно больше, чтобы понять, есть ли следующая страница
    vector<Job> jobs = JobStore(context.Db()).ListForUser(context.CurrentUser().Id(), before, pageSize + 1);
    json items = json::array();
    for (size_t i = 0; i < jobs.size() && int(i) < pageSize; ++i){
        items.push_back(mapper.FromHistoryJob(jobs[i]));
    }
    json next = nullptr;
    if (int(jobs.size()) > pageSize){
        next = to_string(jobs[pageSize - 1].Number());
    }
    context.Send(200, {{"items", items}, {"nextCursor", next}});
}
