#include "finding_store.h"
FindingStore::FindingStore(DbSession& db) : db(db){}

string FindingStore::LinesArray(const vector<uint32_t>& lines) const{
    string text = "{";
    for (size_t i = 0; i < lines.size(); ++i){
        text += (i == 0 ? "" : ",") + to_string(lines[i]);
    }
    return text + "}";
}

uint32_t FindingStore::Add(uint32_t jobId, const NewFinding& finding){
    DbParams params;
    params.Add(jobId);
    params.Add(finding.RuleId());
    params.AddOptional(finding.SourceIp());
    params.AddOptional(finding.DestinationIp());
    params.Add(finding.Description());
    params.Add(LinesArray(finding.Lines()));
    DbResult result = db.Execute("findings/add", params);
    return result.GetUint(0, "id");
}

vector<Finding> FindingStore::ListForJob(uint32_t jobId, uint32_t userId){
    DbParams params;
    params.Add(jobId);
    params.Add(userId);
    DbResult result = db.Execute("findings/list_for_job", params);
    vector<Finding> findings;
    for (int row = 0; row < result.RowCount(); ++row){
        Finding finding(result.GetUint(row, "finding_number"), result.GetText(row, "title"), result.GetText(row, "severity"), result.GetText(row, "description"));
        finding.SetRecommendation(result.GetText(row, "recommendation"));
        finding.SetSourceIp(result.GetText(row, "source_ip"));
        finding.SetPeriod(result.GetText(row, "first_seen"), result.GetText(row, "last_seen"));
        finding.SetRelatedEvents(result.GetUint(row, "related_events"));
        findings.push_back(finding);
    }
    return findings;
}
