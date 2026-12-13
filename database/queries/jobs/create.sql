INSERT INTO analysis_jobs (fk_user_id, user_job_number, fk_source_type_code, original_filename,
                           stored_filename, size_bytes, sha256)
VALUES ($1, $2, $3, $4, $5, $6, $7)
RETURNING id, fk_status_code AS status, iso_time(created_at) AS created_at;
