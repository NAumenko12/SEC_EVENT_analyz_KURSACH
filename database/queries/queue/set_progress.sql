-- обновляем процент выполнения, его показывает сайт
UPDATE analysis_jobs
SET progress_percent = $2, processed_records = $3
WHERE id_job = $1 AND fk_id_status = (SELECT id_status FROM job_statuses WHERE code = 'processing');
