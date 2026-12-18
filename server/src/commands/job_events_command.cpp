#include "job_events_command.h"
#include "store/event_store.h"

JobEventsCommand::JobEventsCommand() : pageSize(50){}

void JobEventsCommand::Run(ApiContext& context, const Job& job) const{
    uint32_t after = context.QueryNumber("after");
    uint32_t finding = context.QueryNumber("finding");
    // берём на одно больше, чтобы понять, есть ли следующая страница
    vector<Event> events = EventStore(context.Db()).ListForJob(job.Id(), context.CurrentUser().Id(), after, finding, pageSize + 1);
    json items = json::array();
    for (size_t i = 0; i < events.size() && int(i) < pageSize; ++i){
        items.push_back(mapper.FromEvent(events[i]));
    }
    json next = nullptr;
    if (int(events.size()) > pageSize){
        next = to_string(events[pageSize - 1].LineNumber());
    }
    context.Send(200, {{"items", items}, {"nextCursor", next}});
}
