#include "job_command.h"
#include "http/api_error.h"
#include "store/job_store.h"

void JobCommand::Execute(ApiContext& context) const{
    uint32_t jobNumber = context.PathNumber(1);
    Job job;
    // чужое задание просто не находится, поэтому 404, а не 403
    if (!JobStore(context.Db()).GetForUser(jobNumber, context.CurrentUser().Id(), job)){
        throw ApiError(404, "Задание не найдено");
    }
    Run(context, job);
}
