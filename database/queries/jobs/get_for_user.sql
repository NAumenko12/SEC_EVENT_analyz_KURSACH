SELECT j.id, j.fk_upload_id AS upload_id, u.original_filename AS filename,
       u.fk_source_type_code AS source_type, u.sha256, j.fk_status_code AS status,
       j.progress, j.processed_records,
       (SELECT count(*) FROM events e WHERE e.fk_job_id = j.id) AS events_created,
       (SELECT count(*) FROM findings f WHERE f.fk_job_id = j.id) AS findings_created,
       (SELECT iso_time(min(h.changed_at)) FROM job_status_history h
        WHERE h.fk_job_id = j.id) AS created_at,
       (SELECT iso_time(max(h.changed_at)) FROM job_status_history h
        WHERE h.fk_job_id = j.id AND h.fk_status_code IN ('completed', 'failed')) AS finished_at,
       (SELECT h.message FROM job_status_history h
        WHERE h.fk_job_id = j.id AND h.fk_status_code = 'failed'
        ORDER BY h.id DESC LIMIT 1) AS error_message
FROM analysis_jobs j
JOIN uploads u ON u.id = j.fk_upload_id
WHERE j.id = $1 AND u.fk_user_id = $2;
