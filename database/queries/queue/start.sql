-- обработчик взял задание в работу
UPDATE analysis_jobs
SET fk_id_status = (SELECT id_status FROM job_statuses WHERE code = 'processing')
WHERE id_job = $1;
