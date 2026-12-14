import { useEffect, useState } from 'react'
import { apiRequest } from '../api/client'
import { Icon } from '../Icon'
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
      <button type="button" onClick={() => load(null)}><Icon name="refresh" /> Обновить историю</button>
      {error && <p role="alert">{error}</p>}
      {!page && !error && <p role="status">Загружаем историю…</p>}
      {page?.items.length === 0 && <p>Загрузок пока нет.</p>}
      {!!page?.items.length && (
        <div className="table-wrap">
          <table className="job-history">
            <thead><tr><th>№</th><th>Файл</th><th>Состояние</th><th>Загружен</th><th></th></tr></thead>
            <tbody>
              {page.items.map((job) => (
                <tr key={job.number}>
                  <td>{job.number}</td>
                  <td>{job.filename}</td>
                  <td className={'status-' + job.status}>{jobStatusLabels[job.status] ?? job.status}</td>
                  <td>{new Date(job.createdAt).toLocaleString('ru-RU')}</td>
                  <td><button type="button" disabled={disabled} onClick={() => onOpen(job)}>Открыть №{job.number}</button></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <div className="user-controls">
        {before && <button type="button" onClick={() => load(null)}>К началу</button>}
        {page?.nextCursor && <button type="button" onClick={() => load(page.nextCursor)}>Более ранние</button>}
      </div>
    </section>
  )
}
