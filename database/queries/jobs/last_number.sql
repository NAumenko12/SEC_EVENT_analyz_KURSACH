-- последний номер задания пользователя, новый будет на 1 больше
SELECT max(user_job_number) AS last_number
FROM analysis_jobs
WHERE fk_id_user = $1;
