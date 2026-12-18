-- история заданий страницами, $2 = 0 значит первая страница
SELECT j.user_job_number, j.original_filename AS filename, t.code AS source_type,
       s.code AS status, iso_time(j.created_at) AS created_at
FROM analysis_jobs j
JOIN source_types t ON t.id_source_type = j.fk_id_source_type
JOIN job_statuses s ON s.id_status = j.fk_id_status
WHERE j.fk_id_user = $1 AND ($2::integer = 0 OR j.user_job_number < $2::integer)
ORDER BY j.user_job_number DESC
LIMIT $3;
