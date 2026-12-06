SELECT id, username, email, fk_role_code AS role, password_hash
FROM users
WHERE id = $1;
