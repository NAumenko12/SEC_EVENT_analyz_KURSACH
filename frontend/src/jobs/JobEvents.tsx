import { useEffect, useState } from 'react'
import { apiRequest } from '../api/client'
import { eventLabels, severityLabels, type Finding, type JobEvent, type Page } from './types'

type Props = { jobNumber: number; token: string; finding: Finding | null; clearFinding: () => void }

export function JobEvents({ jobNumber, token, finding, clearFinding }: Props) {
  const [after, setAfter] = useState<string | null>(null)
  const [version, setVersion] = useState(0)
  const [page, setPage] = useState<Page<JobEvent> | null>(null)
  const [error, setError] = useState('')

  useEffect(() => {
    const request = new AbortController()
    const query = '?after=' + (after ?? '0') + '&finding=' + (finding?.number ?? 0)
    void apiRequest<Page<JobEvent>>('/jobs/' + jobNumber + '/events' + query, { signal: request.signal }, token)
      .then(setPage)
      .catch((reason: Error) => {
        if (!request.signal.aborted) setError(reason.message)
      })
    return () => request.abort()
  }, [jobNumber, token, finding, after, version])

  function load(cursor: string | null) {
    setPage(null)
    setError('')
    setAfter(cursor)
    setVersion(version + 1)
  }

  return (
    <section className="upload-section no-print">
      <h2>{finding ? 'События находки «' + finding.title + '»' : 'События задания'}</h2>
      {finding && <button type="button" onClick={clearFinding}>Все события</button>}
      {error && <p role="alert">{error} <button type="button" onClick={() => load(after)}>Повторить</button></p>}
      {!page && !error && <p role="status">Загружаем события…</p>}
      {page?.items.length === 0 && <p>Событий нет.</p>}
      {!!page?.items.length && (
        <div className="table-wrap">
          <table>
            <thead><tr><th>Запись</th><th>Время</th><th>Тип</th><th>Критичность</th><th>Источник</th><th>Назначение</th><th>Описание</th></tr></thead>
            <tbody>
              {page.items.map((event) => (
                <tr key={event.recordNumber}>
                  <td>{event.recordNumber || '—'}</td>
                  <td>{new Date(event.occurredAt).toLocaleString('ru-RU')}</td>
                  <td>{eventLabels[event.type] ?? event.type}</td>
                  <td className={'severity-' + event.severity}>{severityLabels[event.severity] ?? event.severity}</td>
                  <td>{event.sourceIp || '—'}</td>
                  <td>{event.destinationIp || '—'}</td>
                  <td>{event.message || '—'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <div className="user-controls">
        {after && <button type="button" onClick={() => load(null)}>К началу</button>}
        {page?.nextCursor && <button type="button" onClick={() => load(page.nextCursor)}>Следующие 50</button>}
      </div>
    </section>
  )
}
