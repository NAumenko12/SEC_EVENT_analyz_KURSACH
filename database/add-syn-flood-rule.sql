INSERT INTO detection_rules (
    fk_source_type_code, fk_severity_code, code, name, description,
    threshold_value, time_window_seconds, recommendation
)
VALUES (
    'pcap', 'medium', 'SYN_FLOOD', 'Возможный SYN-флуд',
    'Всплеск пакетов TCP SYN на один IP-адрес и порт назначения',
    30, 10,
    'Сравнить частоту входящих SYN с обычной нагрузкой и проверить состояние сервиса.'
)
ON CONFLICT (code) DO NOTHING;
