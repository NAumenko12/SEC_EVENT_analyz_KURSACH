-- Роль, под которой работают серверная часть и worker.
-- Выполняется администратором после schema.sql. Имя и пароль роли передаются из окружения:
-- psql -v app_user="$DATABASE_USER" -v app_password="$DATABASE_PASSWORD" -f database/roles.sql
-- Роль не может менять схему, справочники и правила, а пишет только туда, куда пишет программа.
-- Журнал состояний заданий она только читает: его заполняет триггер.

\set ON_ERROR_STOP on

SELECT NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = :'app_user') AS is_new_role,
       current_database() AS database_name \gset

\if :is_new_role
CREATE ROLE :"app_user" LOGIN PASSWORD :'app_password';
\else
ALTER ROLE :"app_user" LOGIN PASSWORD :'app_password';
\endif

REVOKE ALL ON DATABASE :"database_name" FROM PUBLIC;
GRANT CONNECT ON DATABASE :"database_name" TO :"app_user";

REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO :"app_user";

REVOKE ALL ON ALL TABLES IN SCHEMA public FROM :"app_user";

GRANT SELECT ON user_roles, source_types, job_statuses, severity_levels, event_outcomes, event_types,
                detection_rules, job_status_history
    TO :"app_user";

GRANT SELECT, INSERT ON users, events, findings, finding_events TO :"app_user";

GRANT SELECT, INSERT, DELETE ON user_sessions TO :"app_user";

GRANT SELECT, INSERT, UPDATE ON analysis_jobs TO :"app_user";
