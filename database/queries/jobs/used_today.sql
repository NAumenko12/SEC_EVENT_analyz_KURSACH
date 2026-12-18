-- сколько байт пользователь загрузил за последние сутки, для дневной квоты
SELECT sum(size_bytes) AS used
FROM analysis_jobs
WHERE fk_id_user = $1 AND created_at > now() - interval '1 day';
