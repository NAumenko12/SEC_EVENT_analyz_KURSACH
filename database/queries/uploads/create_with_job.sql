WITH new_upload AS (
    INSERT INTO uploads (fk_user_id, fk_source_type_code, original_filename,
                         stored_filename, size_bytes, sha256)
    VALUES ($1, $2, $3, $4, $5, $6)
    RETURNING id
), new_job AS (
    INSERT INTO analysis_jobs (fk_upload_id)
    SELECT id FROM new_upload
    RETURNING id, fk_upload_id, fk_status_code
), first_status AS (
    INSERT INTO job_status_history (fk_job_id, fk_status_code)
    SELECT id, fk_status_code FROM new_job
    RETURNING changed_at
)
SELECT new_job.id, new_job.fk_upload_id AS upload_id, new_job.fk_status_code AS status,
       iso_time(first_status.changed_at) AS created_at
FROM new_job, first_status;
