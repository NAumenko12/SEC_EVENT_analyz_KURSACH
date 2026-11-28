import type { FormEvent } from 'react'

type Props = {
  hidden: boolean
  sourceCount: number
  isLoading: boolean
  error: string | null
  canSubmit: boolean
  isUploading: boolean
  isBusy: boolean
  uploadError: string | null
  onFile: (file: File | null, message: string | null) => void
  onRetry: () => void
  onUpload: (event: FormEvent<HTMLFormElement>) => void
}

export function UploadForm({ hidden, sourceCount, isLoading, error, canSubmit, isUploading, isBusy, uploadError, onFile, onRetry, onUpload }: Props) {
  return (
    <section hidden={hidden} className="upload-section no-print" aria-labelledby="upload-title">
      <h2 id="upload-title">Загрузка файла</h2>
      <p>До 20 МБ: журнал SSH (.log, .txt), захват (.pcap) или журнал Suricata (.json, .jsonl).</p>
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
        <button className="upload-button" type="submit" disabled={!canSubmit || isLoading || isUploading || isBusy}>
          {isUploading ? 'Загрузка…' : 'Начать анализ'}
        </button>
      </form>
      {uploadError && <p className="upload-message-error" role="alert">{uploadError}</p>}
    </section>
  )
}
