SELECT coalesce(sum(size_bytes), 0) + $2::bigint <= $3::bigint * 1048576 AS fits
FROM analysis_jobs
WHERE fk_user_id = $1 AND created_at > now() - interval '1 day';
