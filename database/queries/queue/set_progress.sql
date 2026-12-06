UPDATE analysis_jobs
SET progress = $2, processed_records = $3
WHERE id = $1 AND fk_status_code = 'processing';
