-- вход по имени или почте, оба хранятся в нижнем регистре
SELECT u.id_user, u.username, u.email, r.code AS role, u.password_hash
FROM users u
JOIN user_roles r ON r.id_role = u.fk_id_role
WHERE u.username = $1 OR u.email = $1;
