init:
	cd .. && set -a && . ./.env && set +a && \
	PGPASSWORD="$$POSTGRES_ADMIN_PASSWORD" psql -X -q -v ON_ERROR_STOP=1 -h "$$DATABASE_HOST" -p "$$DATABASE_PORT" \
		-U "$$POSTGRES_ADMIN_USER" -d "$$DATABASE_NAME" -f database/schema.sql && \
	PGPASSWORD="$$POSTGRES_ADMIN_PASSWORD" psql -X -q -h "$$DATABASE_HOST" -p "$$DATABASE_PORT" \
		-U "$$POSTGRES_ADMIN_USER" -d "$$DATABASE_NAME" -v app_user="$$DATABASE_USER" -v app_password="$$DATABASE_PASSWORD" \
		-f database/roles.sql
