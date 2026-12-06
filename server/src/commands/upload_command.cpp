#include "upload_command.h"

UploadCommand::UploadCommand(const UploadService& uploads) : uploads(uploads){}

void UploadCommand::Execute(ApiContext& context) const{
    string sourceType = context.FormValue("source_type");
    UploadedFile file = context.File("file");
    Job job = uploads.Save(context.Db(), context.CurrentUser().Id(), sourceType, file);
    context.Send(201, {{"uploadId", job.UploadId()}, {"jobId", job.Id()}, {"status", job.Status()}});
}
