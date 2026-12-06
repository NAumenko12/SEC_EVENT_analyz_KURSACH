#include "job_findings_command.h"
#include "store/finding_store.h"

void JobFindingsCommand::Run(ApiContext& context, const Job& job) const{
    vector<Finding> findings = FindingStore(context.Db()).ListForJob(job.Id(), context.CurrentUser().Id());
    json body = json::array();
    for (size_t i = 0; i < findings.size(); ++i){
        body.push_back(mapper.FromFinding(findings[i]));
    }
    context.Send(200, body);
}
