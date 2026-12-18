-- задание упало, текст ошибки видит пользователь
UPDATE analysis_jobs
SET fk_id_status = (SELECT id_status FROM job_statuses WHERE code = 'failed'),
    error_message = $2, finished_at = now()
WHERE id_job = $1 AND fk_id_status = (SELECT id_status FROM job_statuses WHERE code = 'processing')
RETURNING id_job;
