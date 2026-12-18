-- самое старое задание из очереди, SKIP LOCKED чтобы два потока не взяли одно и то же
SELECT id_job, (SELECT code FROM source_types WHERE id_source_type = fk_id_source_type) AS source_type,
       stored_filename
FROM analysis_jobs
WHERE fk_id_status = (SELECT id_status FROM job_statuses WHERE code = 'queued')
ORDER BY id_job
LIMIT 1
FOR UPDATE SKIP LOCKED;
