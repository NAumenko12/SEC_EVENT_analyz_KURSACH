WITH failed AS (
    UPDATE analysis_jobs
    SET fk_status_code = 'failed'
    WHERE id = $1 AND fk_status_code = 'processing'
    RETURNING id
)
INSERT INTO job_status_history (fk_job_id, fk_status_code, message)
SELECT id, 'failed', $2::text FROM failed
RETURNING id;
