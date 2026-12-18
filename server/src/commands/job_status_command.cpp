#include "job_status_command.h"
#include "store/job_store.h"

void JobStatusCommand::Run(ApiContext& context, const Job& job) const{
    json body = mapper.FromJob(job);
    // для готового pcap добавляем сводку по пакетам
    if (job.Source() == "pcap" && job.Status() == "completed"){
        body["capture"] = mapper.FromCapture(JobStore(context.Db()).GetCapture(job.Id()));
    }
    context.Send(200, body);
}
