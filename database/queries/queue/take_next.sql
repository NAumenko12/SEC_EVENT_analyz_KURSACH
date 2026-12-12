UPDATE analysis_jobs
SET fk_status_code = 'processing'
WHERE id = (SELECT id FROM analysis_jobs
            WHERE fk_status_code = 'queued'
            ORDER BY id
            LIMIT 1
            FOR UPDATE SKIP LOCKED)
RETURNING id, fk_source_type_code AS source_type, stored_filename;
