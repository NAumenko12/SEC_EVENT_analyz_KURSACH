SELECT id, original_filename AS filename, fk_source_type_code AS source_type,
       fk_status_code AS status, iso_time(created_at) AS created_at
FROM analysis_jobs
WHERE fk_user_id = $1 AND ($2::integer = 0 OR id < $2::integer)
ORDER BY id DESC
LIMIT $3;
