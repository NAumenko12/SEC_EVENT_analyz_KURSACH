-- задание готово, меняем только если оно ещё в processing
UPDATE analysis_jobs
SET fk_id_status = (SELECT id_status FROM job_statuses WHERE code = 'completed'),
    progress_percent = 100, processed_records = $2, finished_at = now()
WHERE id_job = $1 AND fk_id_status = (SELECT id_status FROM job_statuses WHERE code = 'processing')
RETURNING id_job;
