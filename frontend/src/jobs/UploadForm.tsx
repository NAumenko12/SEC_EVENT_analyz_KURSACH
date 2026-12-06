import type { FormEvent } from 'react'

export type LogType = 'auth_log' | 'nginx_access'

type Props = {
  hidden: boolean
  sourceCount: number
  isLoading: boolean
  error: string | null
  canSubmit: boolean
  isUploading: boolean
  isBusy: boolean
  uploadError: string | null
  isTextLog: boolean
  logType: LogType
  onLogType: (logType: LogType) => void
  onFile: (file: File | null, message: string | null) => void
  onRetry: () => void
  onUpload: (event: FormEvent<HTMLFormElement>) => void
}

export function UploadForm({ hidden, sourceCount, isLoading, error, canSubmit, isUploading, isBusy, uploadError, isTextLog, logType, onLogType, onFile, onRetry, onUpload }: Props) {
  return (
    <section hidden={hidden} className="upload-section no-print" aria-labelledby="upload-title">
      <h2 id="upload-title">Загрузка файла</h2>
      <p>До 20 МБ: журнал SSH или Nginx (.log, .txt), захват (.pcap) или журнал Suricata (.json, .jsonl).</p>
      {isLoading && <p role="status">Проверяем доступность анализа…</p>}
      {error && (
        <div className="upload-message-error" role="alert">
          <p>Не удалось подключиться к анализу: {error}</p>
          <button type="button" onClick={onRetry}>Повторить</button>
        </div>
      )}
      {!isLoading && !error && sourceCount === 0 && <p>Анализ файлов сейчас недоступен.</p>}
      <form className="upload-form" onSubmit={onUpload}>
        <label>
          Файл для анализа
          <input
            type="file"
            name="file"
            accept=".log,.txt,.pcap,.json,.jsonl"
            disabled={sourceCount === 0 || isLoading || isUploading || isBusy}
            onChange={(event) => {
              const file = event.target.files?.[0] ?? null
              if (file && (!/\.(log|txt|pcap|json|jsonl)$/i.test(file.name) || file.size === 0 || file.size > 20 * 1024 * 1024)) {
                event.target.value = ''
                onFile(null, file.size === 0 ? 'Файл пуст' : file.size > 20 * 1024 * 1024 ? 'Размер файла превышает 20 МБ' : 'Формат файла не поддерживается')
                return
              }
              onFile(file, null)
            }}
          />
        </label>
        {isTextLog && (
          <fieldset className="log-type" disabled={isUploading || isBusy}>
            <legend>Тип журнала</legend>
            <label>
              <input type="radio" name="log_type" value="auth_log" checked={logType === 'auth_log'} onChange={() => onLogType('auth_log')} />
              SSH
            </label>
            <label>
              <input type="radio" name="log_type" value="nginx_access" checked={logType === 'nginx_access'} onChange={() => onLogType('nginx_access')} />
              Nginx
            </label>
          </fieldset>
        )}
        <button className="upload-button" type="submit" disabled={!canSubmit || isLoading || isUploading || isBusy}>
          {isUploading ? 'Загрузка…' : 'Начать анализ'}
        </button>
      </form>
      {uploadError && <p className="upload-message-error" role="alert">{uploadError}</p>}
    </section>
  )
}
