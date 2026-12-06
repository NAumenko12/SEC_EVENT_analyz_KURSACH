#include "rule_store.h"

RuleStore::RuleStore(DbSession& db) : db(db){}

vector<Rule> RuleStore::ListBySource(const string& source){
    DbParams params;
    params.Add(source);
    DbResult result = db.Execute("rules/list_by_source", params);
    vector<Rule> rules;
    for (int row = 0; row < result.RowCount(); ++row){
        int window = 0;
        if (!result.IsNull(row, "time_window_seconds")){
            window = int(result.GetLong(row, "time_window_seconds"));
        }
        rules.push_back(Rule(result.GetUint(row, "id"), result.GetText(row, "code"),
                             int(result.GetLong(row, "threshold_value")), window));
    }
    return rules;
}
