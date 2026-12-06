WITH done AS (
    UPDATE analysis_jobs
    SET fk_status_code = 'completed', progress = 100, processed_records = $2
    WHERE id = $1 AND fk_status_code = 'processing'
    RETURNING id
)
INSERT INTO job_status_history (fk_job_id, fk_status_code)
SELECT id, 'completed' FROM done
RETURNING id;
