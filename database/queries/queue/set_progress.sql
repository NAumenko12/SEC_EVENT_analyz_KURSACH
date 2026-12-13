UPDATE analysis_jobs
SET progress_percent = $2, processed_records = $3
WHERE id = $1 AND fk_status_code = 'processing';
