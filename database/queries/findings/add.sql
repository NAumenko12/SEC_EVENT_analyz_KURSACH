-- сохраняем находку правила и возвращаем её id для связи с событиями
INSERT INTO findings (fk_id_rule, fk_id_job, source_ip, destination_ip, description)
VALUES ($1, $2, $3, $4, $5)
RETURNING id_finding;
