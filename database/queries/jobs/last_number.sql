SELECT max(user_job_number) AS last_number
FROM analysis_jobs
WHERE fk_user_id = $1;
