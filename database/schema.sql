-- Схема базы данных «Анализатор событий безопасности».
-- 15 таблиц: 6 справочников и 9 таблиц с данными. Файл применяется к пустой базе.
-- Первая часть создаёт таблицы, вторая заполняет справочники и правила.

BEGIN;

CREATE TABLE user_roles (
    code VARCHAR(20) PRIMARY KEY,
    name VARCHAR(100) NOT NULL UNIQUE
);

CREATE TABLE source_types (
    code VARCHAR(30) PRIMARY KEY,
    name VARCHAR(100) NOT NULL UNIQUE,
    description TEXT NOT NULL
);

CREATE TABLE job_statuses (
    code VARCHAR(20) PRIMARY KEY,
    name VARCHAR(100) NOT NULL UNIQUE
);

CREATE TABLE severity_levels (
    code VARCHAR(20) PRIMARY KEY,
    name VARCHAR(100) NOT NULL UNIQUE,
    rank SMALLINT NOT NULL UNIQUE,

    CONSTRAINT chk_severity_levels_rank CHECK (rank BETWEEN 0 AND 4)
);

CREATE TABLE event_outcomes (
    code VARCHAR(20) PRIMARY KEY,
    name VARCHAR(100) NOT NULL UNIQUE
);

CREATE TABLE event_types (
    code VARCHAR(50) PRIMARY KEY,
    fk_source_type_code VARCHAR(30) NOT NULL REFERENCES source_types(code),
    name VARCHAR(150) NOT NULL,
    description TEXT NOT NULL
);

CREATE TABLE users (
    id INTEGER GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    fk_role_code VARCHAR(20) NOT NULL DEFAULT 'user' REFERENCES user_roles(code),
    username VARCHAR(50) NOT NULL UNIQUE,
    email VARCHAR(255) NOT NULL UNIQUE,
    password_hash VARCHAR(255) NOT NULL,

    CONSTRAINT chk_users_username CHECK (username = lower(username) AND length(trim(username)) > 0),
    CONSTRAINT chk_users_email CHECK (email = lower(email) AND length(trim(email)) > 0),
    CONSTRAINT chk_users_password_hash CHECK (length(password_hash) > 0)
);

CREATE TABLE user_sessions (
    id INTEGER GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    fk_user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash CHAR(64) NOT NULL UNIQUE,
    expires_at TIMESTAMPTZ NOT NULL,

    CONSTRAINT chk_user_sessions_token_hash CHECK (token_hash ~ '^[0-9a-f]{64}$')
);

CREATE TABLE uploads (
    id INTEGER GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    fk_user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    fk_source_type_code VARCHAR(30) NOT NULL REFERENCES source_types(code),
    original_filename VARCHAR(255) NOT NULL,
    stored_filename VARCHAR(255) NOT NULL UNIQUE,
    size_bytes BIGINT NOT NULL,
    sha256 CHAR(64) NOT NULL,

    CONSTRAINT chk_uploads_original_filename CHECK (length(trim(original_filename)) > 0),
    CONSTRAINT chk_uploads_stored_filename CHECK (length(trim(stored_filename)) > 0),
    CONSTRAINT chk_uploads_size CHECK (size_bytes > 0),
    CONSTRAINT chk_uploads_sha256 CHECK (sha256 ~ '^[0-9a-f]{64}$')
);

CREATE TABLE analysis_jobs (
    id INTEGER GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    fk_upload_id INTEGER NOT NULL UNIQUE REFERENCES uploads(id) ON DELETE CASCADE,
    fk_status_code VARCHAR(20) NOT NULL DEFAULT 'queued' REFERENCES job_statuses(code),
    progress SMALLINT NOT NULL DEFAULT 0,
    processed_records BIGINT NOT NULL DEFAULT 0,

    CONSTRAINT chk_analysis_jobs_progress CHECK (progress BETWEEN 0 AND 100),
    CONSTRAINT chk_analysis_jobs_processed CHECK (processed_records >= 0)
);

CREATE TABLE job_status_history (
    id INTEGER GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    fk_job_id INTEGER NOT NULL REFERENCES analysis_jobs(id) ON DELETE CASCADE,
    fk_status_code VARCHAR(20) NOT NULL REFERENCES job_statuses(code),
    message TEXT,
    changed_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE detection_rules (
    id INTEGER GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    fk_source_type_code VARCHAR(30) NOT NULL REFERENCES source_types(code),
    fk_severity_code VARCHAR(20) NOT NULL REFERENCES severity_levels(code),
    code VARCHAR(50) NOT NULL UNIQUE,
    name VARCHAR(150) NOT NULL,
    description TEXT NOT NULL,
    threshold_value INTEGER NOT NULL,
    time_window_seconds INTEGER,
    recommendation TEXT NOT NULL,

    CONSTRAINT chk_detection_rules_code CHECK (code ~ '^[A-Z0-9_]+$'),
    CONSTRAINT chk_detection_rules_threshold CHECK (threshold_value > 0),
    CONSTRAINT chk_detection_rules_window CHECK (time_window_seconds IS NULL OR time_window_seconds > 0)
);

CREATE TABLE events (
    id INTEGER GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    fk_job_id INTEGER NOT NULL REFERENCES analysis_jobs(id) ON DELETE CASCADE,
    fk_event_type_code VARCHAR(50) NOT NULL REFERENCES event_types(code),
    fk_severity_code VARCHAR(20) NOT NULL DEFAULT 'info' REFERENCES severity_levels(code),
    fk_outcome_code VARCHAR(20) REFERENCES event_outcomes(code),
    occurred_at TIMESTAMPTZ NOT NULL,
    source_ip INET,
    destination_ip INET,
    source_port INTEGER,
    destination_port INTEGER,
    protocol VARCHAR(20),
    capture_truncated BOOLEAN,
    hostname VARCHAR(255),
    username VARCHAR(100),
    process_name VARCHAR(100),
    message TEXT,
    raw_event TEXT NOT NULL,
    source_line_number BIGINT NOT NULL,

    CONSTRAINT chk_events_source_port CHECK (source_port BETWEEN 0 AND 65535),
    CONSTRAINT chk_events_destination_port CHECK (destination_port BETWEEN 0 AND 65535),
    CONSTRAINT chk_events_raw_event CHECK (length(raw_event) > 0),
    CONSTRAINT chk_events_line_number CHECK (source_line_number > 0),
    CONSTRAINT uq_events_job_line UNIQUE (fk_job_id, source_line_number)
);

CREATE TABLE findings (
    id INTEGER GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    fk_rule_id INTEGER NOT NULL REFERENCES detection_rules(id),
    fk_job_id INTEGER NOT NULL REFERENCES analysis_jobs(id) ON DELETE CASCADE,
    source_ip INET,
    destination_ip INET,
    description TEXT NOT NULL,

    CONSTRAINT chk_findings_description CHECK (length(trim(description)) > 0)
);

CREATE TABLE finding_events (
    id INTEGER GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    fk_finding_id INTEGER NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    fk_event_id INTEGER NOT NULL REFERENCES events(id) ON DELETE CASCADE,

    CONSTRAINT uq_finding_events_pair UNIQUE (fk_finding_id, fk_event_id)
);

CREATE FUNCTION iso_time(moment TIMESTAMPTZ) RETURNS TEXT
LANGUAGE sql IMMUTABLE AS $$
    SELECT to_char(moment AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"');
$$;

INSERT INTO user_roles (code, name) VALUES
    ('user', 'Пользователь'),
    ('admin', 'Администратор');

INSERT INTO source_types (code, name, description) VALUES
    ('auth_log', 'Журнал SSH (auth.log)', 'Журнал аутентификации Linux: входы по SSH и sudo'),
    ('nginx_access', 'Журнал Nginx (access.log)', 'Журнал HTTP-запросов веб-сервера Nginx'),
    ('suricata_eve', 'Журнал Suricata (eve.json)', 'Журнал срабатываний системы обнаружения вторжений Suricata'),
    ('pcap', 'Захват трафика (PCAP)', 'Файл с перехваченными сетевыми пакетами');

INSERT INTO job_statuses (code, name) VALUES
    ('queued', 'Ожидает обработки'),
    ('processing', 'Анализируется'),
    ('completed', 'Завершено'),
    ('failed', 'Ошибка');

INSERT INTO severity_levels (code, name, rank) VALUES
    ('info', 'Информация', 0),
    ('low', 'Низкий', 1),
    ('medium', 'Средний', 2),
    ('high', 'Высокий', 3),
    ('critical', 'Критический', 4);

INSERT INTO event_outcomes (code, name) VALUES
    ('success', 'Успешно'),
    ('failure', 'Неуспешно'),
    ('unknown', 'Неизвестно');

INSERT INTO event_types (code, fk_source_type_code, name, description) VALUES
    ('failed_ssh_login', 'auth_log', 'Неудачный вход по SSH', 'Неверный пароль или ключ при входе по SSH'),
    ('invalid_user_login', 'auth_log', 'Вход неизвестного пользователя', 'Попытка входа под несуществующим именем'),
    ('successful_ssh_login', 'auth_log', 'Успешный вход по SSH', 'Пользователь вошёл по SSH'),
    ('sudo_command', 'auth_log', 'Команда sudo', 'Запуск команды с правами администратора'),
    ('web_request', 'nginx_access', 'HTTP-запрос', 'Запрос к веб-серверу из журнала Nginx'),
    ('ids_alert', 'suricata_eve', 'Срабатывание Suricata', 'Запись типа alert из журнала Suricata'),
    ('network_packet', 'pcap', 'Сетевой пакет', 'Пакет из файла захвата трафика');

-- 11 правил из таблицы 1 ТЗ
INSERT INTO detection_rules (fk_source_type_code, fk_severity_code, code, name, description,
                             threshold_value, time_window_seconds, recommendation) VALUES
    ('auth_log', 'high', 'SSH_BRUTE_FORCE', 'Перебор пароля',
     'Не менее 10 неудачных входов по SSH с одного IP-адреса за 120 с',
     10, 120, 'Проверить источник соединений и при подтверждении атаки ограничить доступ с этого IP-адреса.'),

    ('nginx_access', 'medium', 'SENSITIVE_PATH_PROBING', 'Обращение к служебным путям',
     'Хотя бы один запрос к служебному пути: /.env, /.git/, /wp-admin, /phpmyadmin, /backup',
     1, NULL, 'Проверить IP-адрес и убедиться, что служебные файлы недоступны извне.'),

    ('nginx_access', 'medium', 'WEB_SCANNING', 'Веб-сканирование',
     'Не менее 20 разных путей от одного IP-адреса за 60 с',
     20, 60, 'Проверить запросы источника и при необходимости ограничить частоту запросов.'),

    ('nginx_access', 'medium', 'HIGH_HTTP_ERROR_RATE', 'Много ошибок HTTP',
     'Не менее 30 ответов с кодом 400 и выше для одного IP-адреса за 60 с',
     30, 60, 'Проверить ошибки сервера и активность IP-адреса.'),

    ('pcap', 'high', 'PORT_SCAN', 'Сканирование портов',
     'Не менее 20 разных TCP-портов одного узла с одного адреса за 30 с',
     20, 30, 'Проверить источник трафика и ограничить сетевой доступ при подтверждении сканирования.'),

    ('pcap', 'medium', 'HORIZONTAL_SCAN', 'Горизонтальное сканирование',
     'Не менее 15 разных узлов на одном TCP-порту с одного адреса за 30 с',
     15, 30, 'Проверить, связан ли источник с разрешённой инвентаризацией сети.'),

    ('pcap', 'medium', 'ICMP_SWEEP', 'Поиск узлов по ICMP',
     'Запросы ICMP Echo к 10 и более разным адресам с одного адреса за 30 с',
     10, 30, 'Проверить источник и назначение запросов. Запрос не доказывает, что узел ответил.'),

    ('pcap', 'medium', 'UDP_SCAN', 'UDP-сканирование',
     'Не менее 5 UDP-портов одного узла, на которые пришёл ответ ICMP «порт недоступен», за 30 с',
     5, 30, 'Проверить, не является ли серия запросов частью штатной диагностики.'),

    ('pcap', 'medium', 'SYN_FLOOD', 'Возможный SYN-флуд',
     'Не менее 30 пакетов TCP SYN на один адрес и порт за 10 с',
     30, 10, 'Сравнить частоту входящих SYN с обычной нагрузкой и проверить состояние сервиса.'),

    ('suricata_eve', 'critical', 'CRITICAL_SURICATA_ALERT', 'Критическое срабатывание',
     'Срабатывание Suricata с уровнем важности 1 (наивысшим)',
     1, NULL, 'Изучить сигнатуру, связанные сетевые соединения и затронутые узлы.'),

    ('suricata_eve', 'high', 'REPEATED_SURICATA_ALERTS', 'Серия срабатываний',
     'Не менее 5 срабатываний Suricata с одного IP-адреса за 60 с',
     5, 60, 'Проверить сигнатуры и связанные события.');

COMMIT;
