SELECT id, user_job_number, original_filename AS filename, fk_source_type_code AS source_type, sha256,
       fk_status_code AS status, progress_percent, processed_records, error_message,
       iso_time(created_at) AS created_at, iso_time(finished_at) AS finished_at
FROM analysis_jobs
WHERE user_job_number = $1 AND fk_user_id = $2;
