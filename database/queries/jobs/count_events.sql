SELECT count(*) AS total
FROM events
WHERE fk_job_id = $1;
