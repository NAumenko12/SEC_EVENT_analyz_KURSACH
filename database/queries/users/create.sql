-- новый пользователь всегда с ролью user, повтор имени или почты ловит UNIQUE
INSERT INTO users (fk_id_role, username, email, password_hash)
VALUES ((SELECT id_role FROM user_roles WHERE code = 'user'), $1, $2, $3)
RETURNING id_user, username, email, 'user' AS role, password_hash;
