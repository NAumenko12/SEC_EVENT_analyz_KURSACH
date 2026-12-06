WITH abandoned AS (
    UPDATE analysis_jobs
    SET fk_status_code = 'failed'
    WHERE fk_status_code = 'processing'
    RETURNING id
)
INSERT INTO job_status_history (fk_job_id, fk_status_code, message)
SELECT id, 'failed', 'Обработка прервана остановкой worker. Загрузите файл повторно' FROM abandoned
RETURNING id;
