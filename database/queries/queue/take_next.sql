WITH next_job AS (
    SELECT id FROM analysis_jobs
    WHERE fk_status_code = 'queued'
    ORDER BY id
    LIMIT 1
    FOR UPDATE SKIP LOCKED
), taken AS (
    UPDATE analysis_jobs j
    SET fk_status_code = 'processing', progress = 0, processed_records = 0
    FROM next_job
    WHERE j.id = next_job.id
    RETURNING j.id, j.fk_upload_id
), new_status AS (
    INSERT INTO job_status_history (fk_job_id, fk_status_code)
    SELECT id, 'processing' FROM taken
)
SELECT taken.id, u.fk_source_type_code AS source_type, u.stored_filename
FROM taken
JOIN uploads u ON u.id = taken.fk_upload_id;
