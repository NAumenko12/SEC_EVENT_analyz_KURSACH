import { useState } from 'react'
import type { FormEvent } from 'react'
import { apiRequest } from '../api/client'
import type { AuthSession } from './types'
import { authErrors, hasErrors } from './authErrors'

type AuthScreenProps = {
  onAuthenticated: (session: AuthSession) => void
}

export function AuthScreen({ onAuthenticated }: AuthScreenProps) {
  const [mode, setMode] = useState<'login' | 'register'>('login')
  const [username, setUsername] = useState('')
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [isSubmitting, setIsSubmitting] = useState(false)
  const [showErrors, setShowErrors] = useState(false)
  const errors = showErrors ? authErrors(mode, { username, email, password }) : {}

  const submit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault()
    setError(null)
    if (hasErrors(authErrors(mode, { username, email, password }))) {
      setShowErrors(true)
      return
    }
    setIsSubmitting(true)
    try {
      const session = await apiRequest<AuthSession>(
        mode === 'login' ? '/auth/login' : '/auth/register',
        {
          method: 'POST',
          body: JSON.stringify(
            mode === 'login'
              ? { login: username, password }
              : { username, email, password },
          ),
        },
      )
      onAuthenticated(session)
    } catch (requestError) {
      setError(
        requestError instanceof Error
          ? requestError.message
          : 'Не удалось выполнить запрос',
      )
    } finally {
      setIsSubmitting(false)
    }
  }

  const changeMode = (nextMode: 'login' | 'register') => {
    setMode(nextMode)
    setPassword('')
    setError(null)
    setShowErrors(false)
  }

  return (
    <main className="auth-page">
      <section className="auth-card">
        <p className="auth-product">Security Event Analyzer</p>
        <div className="auth-tabs" role="tablist">
          <button
            className={mode === 'login' ? 'auth-tab-active' : ''}
            type="button"
            onClick={() => changeMode('login')}
          >
            Вход
          </button>
          <button
            className={mode === 'register' ? 'auth-tab-active' : ''}
            type="button"
            onClick={() => changeMode('register')}
          >
            Регистрация
          </button>
        </div>

        <form className="auth-form" onSubmit={submit} noValidate>
          <label>
            <span>{mode === 'login' ? 'Логин или email' : 'Имя пользователя'}</span>
            <input
              value={username}
              onChange={(event) => setUsername(event.target.value)}
              maxLength={254}
              autoComplete="username"
              aria-invalid={errors.username !== undefined}
            />
            {errors.username && <small className="field-error">{errors.username}</small>}
          </label>

          {mode === 'register' && (
            <label>
              <span>Email</span>
              <input
                type="email"
                value={email}
                onChange={(event) => setEmail(event.target.value)}
                maxLength={254}
                autoComplete="email"
                aria-invalid={errors.email !== undefined}
              />
              {errors.email && <small className="field-error">{errors.email}</small>}
            </label>
          )}

          <label>
            <span>Пароль</span>
            <input
              type="password"
              value={password}
              onChange={(event) => setPassword(event.target.value)}
              maxLength={128}
              autoComplete={mode === 'login' ? 'current-password' : 'new-password'}
              aria-invalid={errors.password !== undefined}
            />
            {errors.password && <small className="field-error">{errors.password}</small>}
            {mode === 'register' && !errors.password && (
              <small>Минимум 15 символов. Можно использовать фразу с пробелами.</small>
            )}
          </label>

          {error && <div className="auth-error" role="alert">{error}</div>}

          <button className="auth-submit" type="submit" disabled={isSubmitting}>
            {isSubmitting
              ? 'Проверяем…'
              : mode === 'login'
                ? 'Войти'
                : 'Создать аккаунт'}
          </button>
        </form>

      </section>
    </main>
  )
}
