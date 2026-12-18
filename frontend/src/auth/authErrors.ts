// Те же правила, что у серверной части в UserValidator: ошибку видно сразу под полем.
export type AuthFields = {
  username: string
  email: string
  password: string
}

export type AuthErrors = Partial<Record<keyof AuthFields, string>>

const namePattern = /^[A-Za-z0-9_.-]+$/

function emailError(email: string): string | undefined {
  if (email === '') {
    return 'Введите адрес электронной почты'
  }
  const at = email.indexOf('@')
  const isOk =
    email.length <= 254 &&
    at > 0 &&
    email.indexOf('@', at + 1) === -1 &&
    email.indexOf('.', at + 1) !== -1 &&
    !email.endsWith('.') &&
    !/\s/.test(email)
  return isOk ? undefined : 'Некорректный адрес электронной почты, например name@mail.ru'
}

function registerErrors(fields: AuthFields): AuthErrors {
  const errors: AuthErrors = {}
  const { username, password } = fields
  if (username.length < 3 || username.length > 32) {
    errors.username = 'Имя пользователя должно содержать от 3 до 32 символов'
  } else if (!namePattern.test(username)) {
    errors.username = 'Допустимы только латинские буквы, цифры и символы _ . -'
  }
  errors.email = emailError(fields.email)
  if (password.length < 15 || password.length > 128) {
    errors.password = `Пароль должен содержать от 15 до 128 символов, сейчас ${password.length}`
  }
  return errors
}

function loginErrors(fields: AuthFields): AuthErrors {
  return {
    username: fields.username === '' ? 'Введите логин или email' : undefined,
    password: fields.password === '' ? 'Введите пароль' : undefined,
  }
}

export function authErrors(mode: 'login' | 'register', fields: AuthFields): AuthErrors {
  return mode === 'register' ? registerErrors(fields) : loginErrors(fields)
}

export function hasErrors(errors: AuthErrors): boolean {
  return Object.values(errors).some((message) => message !== undefined)
}
