SELECT count(*) AS total
FROM findings
WHERE fk_id_job = $1;
