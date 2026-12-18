-- правила обнаружения для типа файла с порогом и окном из базы
SELECT r.id_rule, r.code, r.threshold_value, r.time_window_seconds
FROM detection_rules r
JOIN source_types t ON t.id_source_type = r.fk_id_source_type
WHERE t.code = $1
ORDER BY r.id_rule;
