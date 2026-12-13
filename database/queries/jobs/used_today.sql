SELECT sum(size_bytes) AS used
FROM analysis_jobs
WHERE fk_user_id = $1 AND created_at > now() - interval '1 day';
