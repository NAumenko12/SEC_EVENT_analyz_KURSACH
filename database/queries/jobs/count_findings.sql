SELECT count(*) AS total
FROM findings
WHERE fk_job_id = $1;
