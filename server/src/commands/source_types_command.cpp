#include "source_types_command.h"
#include "store/source_type_store.h"

void SourceTypesCommand::Execute(ApiContext& context) const{
    vector<SourceType> types = SourceTypeStore(context.Db()).List();
    json body = json::array();
    for (size_t i = 0; i < types.size(); ++i){
        body.push_back(mapper.FromSourceType(types[i]));
    }
    context.Send(200, body);
}
