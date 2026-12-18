-- новое задание сразу в статусе queued, так оно попадает в очередь обработчика
INSERT INTO analysis_jobs (fk_id_user, user_job_number, fk_id_source_type, fk_id_status, original_filename,
                           stored_filename, size_bytes, sha256)
VALUES ($1, $2,
        (SELECT id_source_type FROM source_types WHERE code = $3),
        (SELECT id_status FROM job_statuses WHERE code = 'queued'),
        $4, $5, $6, $7)
RETURNING id_job, 'queued' AS status, iso_time(created_at) AS created_at;
