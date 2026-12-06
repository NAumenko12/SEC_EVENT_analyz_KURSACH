#include "upload_store.h"

UploadStore::UploadStore(DbSession& db) : db(db){}

Job UploadStore::CreateWithJob(const NewUpload& upload){
    DbParams params;
    params.Add(upload.UserId());
    params.Add(upload.Source());
    params.Add(upload.OriginalName());
    params.Add(upload.StoredName());
    params.Add(upload.SizeBytes());
    params.Add(upload.Sha256());
    DbResult result = db.Execute("uploads/create_with_job", params);
    Job job(result.GetUint(0, "id"), upload.OriginalName(), upload.Source(), result.GetText(0, "status"));
    job.SetUpload(result.GetUint(0, "upload_id"), upload.Sha256());
    job.SetTimes(result.GetText(0, "created_at"), "");
    return job;
}
