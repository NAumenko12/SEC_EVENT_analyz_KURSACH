-- сколько событий создано в задании
SELECT count(*) AS total
FROM events
WHERE fk_id_job = $1;
