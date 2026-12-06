#include "source_type_store.h"

SourceTypeStore::SourceTypeStore(DbSession& db) : db(db){}

vector<SourceType> SourceTypeStore::List(){
    DbResult result = db.Execute("source_types/list", DbParams());
    vector<SourceType> types;
    for (int row = 0; row < result.RowCount(); ++row){
        types.push_back(SourceType(result.GetText(row, "code"), result.GetText(row, "name"),
                                   result.GetText(row, "description")));
    }
    return types;
}
