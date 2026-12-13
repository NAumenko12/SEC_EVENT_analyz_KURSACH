import { useEffect, useState } from 'react'
import { apiRequest } from '../api/client'
import { jobStatusLabels, type HistoryJob, type Page } from './types'

type Props = {
  token: string
  onOpen: (job: HistoryJob) => void
  disabled: boolean
}

export function JobHistory({ token, onOpen, disabled }: Props) {
  const [before, setBefore] = useState<string | null>(null)
  const [version, setVersion] = useState(0)
  const [page, setPage] = useState<Page<HistoryJob> | null>(null)
  const [error, setError] = useState('')

  useEffect(() => {
    const request = new AbortController()
    void apiRequest<Page<HistoryJob>>(before ? '/jobs?before=' + before : '/jobs', { signal: request.signal }, token)
      .then(setPage)
      .catch((reason: Error) => {
        if (!request.signal.aborted) setError(reason.message)
      })
    return () => request.abort()
  }, [before, token, version])

  function load(cursor: string | null) {
    setPage(null)
    setError('')
    setBefore(cursor)
    setVersion(version + 1)
  }

  return (
    <section className="upload-section">
      <h2>История загрузок</h2>
      <button type="button" onClick={() => load(null)}>Обновить историю</button>
      {error && <p role="alert">{error}</p>}
      {!page && !error && <p role="status">Загружаем историю…</p>}
      {page?.items.length === 0 && <p>Загрузок пока нет.</p>}
      {!!page?.items.length && (
        <ul className="job-history">
          {page.items.map((job) => (
            <li key={job.number}>
              <button type="button" disabled={disabled} onClick={() => onOpen(job)}>Открыть №{job.number}</button>
              <span>{job.filename} · {jobStatusLabels[job.status] ?? job.status} · {new Date(job.createdAt).toLocaleString('ru-RU')}</span>
            </li>
          ))}
        </ul>
      )}
      <div className="user-controls">
        {before && <button type="button" onClick={() => load(null)}>К началу</button>}
        {page?.nextCursor && <button type="button" onClick={() => load(page.nextCursor)}>Более ранние</button>}
      </div>
    </section>
  )
}
