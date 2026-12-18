-- при запуске обработчика закрываем задания, прерванные его прошлой остановкой
UPDATE analysis_jobs
SET fk_id_status = (SELECT id_status FROM job_statuses WHERE code = 'failed'), finished_at = now(),
    error_message = 'Обработка прервана остановкой worker. Загрузите файл повторно'
WHERE fk_id_status = (SELECT id_status FROM job_statuses WHERE code = 'processing')
RETURNING id_job;
