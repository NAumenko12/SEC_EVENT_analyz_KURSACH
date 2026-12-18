-- задание по его номеру у пользователя, чужое не найдётся
SELECT j.id_job, j.user_job_number, j.original_filename AS filename, t.code AS source_type, j.sha256,
       s.code AS status, j.progress_percent, j.processed_records, j.error_message,
       iso_time(j.created_at) AS created_at, iso_time(j.finished_at) AS finished_at
FROM analysis_jobs j
JOIN source_types t ON t.id_source_type = j.fk_id_source_type
JOIN job_statuses s ON s.id_status = j.fk_id_status
WHERE j.user_job_number = $1 AND j.fk_id_user = $2;
