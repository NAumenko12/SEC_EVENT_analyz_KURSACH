#include "json_mapper.h"

json JsonMapper::TextOrNull(const string& text){
    if (text.empty()){
        return nullptr;
    }
    return text;
}

json JsonMapper::FromUser(const User& user) const{
    return {{"id", user.Id()}, {"username", user.Username()}, {"email", user.Email()}, {"role", user.Role()}};
}

json JsonMapper::FromSourceType(const SourceType& type) const{
    return {{"code", type.Code()}, {"name", type.Name()}, {"description", type.Description()}};
}

json JsonMapper::FromHistoryJob(const Job& job) const{
    return {{"id", job.Id()}, {"filename", job.Filename()}, {"sourceType", job.Source()},
            {"status", job.Status()}, {"createdAt", job.CreatedAt()}};
}

json JsonMapper::FromJob(const Job& job) const{
    return {
        {"id", job.Id()},
        {"uploadId", job.UploadId()},
        {"status", job.Status()},
        {"progress", job.Progress()},
        {"processedRecords", job.ProcessedRecords()},
        {"eventsCreated", job.EventsCreated()},
        {"findingsCreated", job.FindingsCreated()},
        {"errorMessage", TextOrNull(job.ErrorMessage())},
        {"filename", job.Filename()},
        {"sourceType", job.Source()},
        {"sha256", job.Sha256()},
        {"createdAt", job.CreatedAt()},
        {"finishedAt", TextOrNull(job.FinishedAt())}
    };
}

json JsonMapper::FromCapture(const CaptureSummary& capture) const{
    return {{"packets", capture.Packets()}, {"tcp", capture.Tcp()}, {"udp", capture.Udp()},
            {"truncated", capture.Truncated()}, {"complete", true},
            {"firstPacket", capture.FirstPacket()}, {"lastPacket", capture.LastPacket()}};
}

json JsonMapper::FromFinding(const Finding& finding) const{
    return {
        {"id", finding.Id()},
        {"title", finding.Title()},
        {"severity", finding.Severity()},
        {"description", finding.Description()},
        {"sourceIp", TextOrNull(finding.SourceIp())},
        {"firstSeen", finding.FirstSeen()},
        {"lastSeen", finding.LastSeen()},
        {"recommendation", TextOrNull(finding.Recommendation())},
        {"relatedEvents", finding.RelatedEvents()}
    };
}

json JsonMapper::FromEvent(const Event& event) const{
    return {
        {"id", to_string(event.Id())},
        {"occurredAt", event.OccurredAt()},
        {"type", event.Type()},
        {"severity", event.Severity()},
        {"sourceIp", event.SourceIp()},
        {"destinationIp", event.DestinationIp()},
        {"message", event.Message()},
        {"recordNumber", event.LineNumber()}
    };
}
