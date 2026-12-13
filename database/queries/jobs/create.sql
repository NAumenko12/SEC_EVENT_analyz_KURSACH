INSERT INTO analysis_jobs (fk_user_id, user_job_number, fk_source_type_code, original_filename,
                           stored_filename, size_bytes, sha256)
SELECT $1::integer, coalesce(max(user_job_number), 0) + 1, $2::text, $3::text, $4::text, $5::integer, $6::text
FROM analysis_jobs
WHERE fk_user_id = $1::integer
RETURNING id, user_job_number, fk_status_code AS status, iso_time(created_at) AS created_at;
