#include "finding_store.h"
FindingStore::FindingStore(DbSession& db) : db(db){}

string FindingStore::LinesArray(const vector<uint32_t>& lines) const{
    // номера строк в виде массива PostgreSQL {1,2,3} для одного запроса
    string text = "{";
    for (size_t i = 0; i < lines.size(); ++i){
        text += (i == 0 ? "" : ",") + to_string(lines[i]);
    }
    return text + "}";
}

uint32_t FindingStore::Add(uint32_t jobId, const NewFinding& finding){
    DbParams params;
    params.Add(finding.RuleId());
    params.Add(jobId);
    params.AddOptional(finding.SourceIp());
    params.AddOptional(finding.DestinationIp());
    params.Add(finding.Description());
    uint32_t findingId = db.Execute("findings/add", params).GetUint(0, "id_finding");
    DbParams links;
    links.Add(findingId);
    links.Add(jobId);
    links.Add(LinesArray(finding.Lines()));
    // связываем находку со всеми её событиями одним запросом
    db.Execute("findings/link_events", links);
    return findingId;
}

vector<Finding> FindingStore::ListForJob(uint32_t jobId, uint32_t userId){
    DbParams params;
    params.Add(jobId);
    params.Add(userId);
    DbResult result = db.Execute("findings/list_for_job", params);
    vector<Finding> findings;
    for (int row = 0; row < result.RowCount(); ++row){
        Finding finding(uint32_t(row + 1), result.GetText(row, "title"), result.GetText(row, "severity"), result.GetText(row, "description"));
        finding.SetRecommendation(result.GetText(row, "recommendation"));
        finding.SetSourceIp(result.GetText(row, "source_ip"));
        finding.SetPeriod(result.GetText(row, "first_seen"), result.GetText(row, "last_seen"));
        finding.SetRelatedEvents(result.GetUint(row, "related_events"));
        findings.push_back(finding);
    }
    return findings;
}
