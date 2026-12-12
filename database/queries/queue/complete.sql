UPDATE analysis_jobs
SET fk_status_code = 'completed', progress = 100, processed_records = $2, finished_at = now()
WHERE id = $1 AND fk_status_code = 'processing'
RETURNING id;
