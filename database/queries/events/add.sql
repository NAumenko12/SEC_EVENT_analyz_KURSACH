-- сохраняем одно событие из файла, коды типа, важности и исхода переводим в id справочников
INSERT INTO events (fk_id_job, fk_id_event_type, fk_id_severity, fk_id_outcome, occurred_at,
                    source_ip, destination_ip, source_port, destination_port, protocol,
                    capture_truncated, username, message, source_line_number)
VALUES ($1,
        (SELECT id_event_type FROM event_types WHERE code = $2),
        (SELECT id_severity FROM severity_levels WHERE code = $3),
        (SELECT id_outcome FROM event_outcomes WHERE code = $4),
        $5, $6, $7, $8, $9, $10, $11, $12, $13, $14);
