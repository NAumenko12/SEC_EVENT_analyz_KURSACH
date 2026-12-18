-- сколько находок создано в задании
SELECT count(*) AS total
FROM findings
WHERE fk_id_job = $1;
