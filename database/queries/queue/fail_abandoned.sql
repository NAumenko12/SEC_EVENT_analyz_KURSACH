UPDATE analysis_jobs
SET fk_status_code = 'failed', finished_at = now(),
    error_message = 'Обработка прервана остановкой worker. Загрузите файл повторно'
WHERE fk_status_code = 'processing'
RETURNING id;
