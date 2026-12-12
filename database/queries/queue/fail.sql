UPDATE analysis_jobs
SET fk_status_code = 'failed', error_message = $2, finished_at = now()
WHERE id = $1 AND fk_status_code = 'processing'
RETURNING id;
