const TOKEN_KEY = 'sea_session_token'

export const SESSION_EXPIRED_EVENT = 'sea-session-expired'

export function readSavedToken(): string | null {
  return window.localStorage.getItem(TOKEN_KEY)
}

export function saveToken(token: string) {
  window.localStorage.setItem(TOKEN_KEY, token)
}

export function forgetToken() {
  window.localStorage.removeItem(TOKEN_KEY)
}
