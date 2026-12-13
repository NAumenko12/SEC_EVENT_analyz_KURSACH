SELECT user_job_number, original_filename AS filename, fk_source_type_code AS source_type,
       fk_status_code AS status, iso_time(created_at) AS created_at
FROM analysis_jobs
WHERE fk_user_id = $1 AND ($2::integer = 0 OR user_job_number < $2::integer)
ORDER BY user_job_number DESC
LIMIT $3;
