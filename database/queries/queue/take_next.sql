SELECT id, fk_source_type_code AS source_type, stored_filename
FROM analysis_jobs
WHERE fk_status_code = 'queued'
ORDER BY id
LIMIT 1
FOR UPDATE SKIP LOCKED;
