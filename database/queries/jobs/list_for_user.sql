SELECT j.id, u.original_filename AS filename, u.fk_source_type_code AS source_type,
       j.fk_status_code AS status,
       (SELECT iso_time(min(h.changed_at)) FROM job_status_history h
        WHERE h.fk_job_id = j.id) AS created_at
FROM analysis_jobs j
JOIN uploads u ON u.id = j.fk_upload_id
WHERE u.fk_user_id = $1 AND ($2::integer = 0 OR j.id < $2::integer)
ORDER BY j.id DESC
LIMIT $3;
