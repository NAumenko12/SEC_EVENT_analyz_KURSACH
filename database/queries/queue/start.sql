UPDATE analysis_jobs
SET fk_status_code = 'processing'
WHERE id = $1;
