import { apiRequest } from '../api/client'
import { type JobEvent, type Page } from './types'
import { csvCell } from './csvCell'

export async function exportEvents(jobId: number, token: string) {
  const lines = ['Номер,Время,Тип,Критичность,Источник,Назначение,Описание\r\n']
  let cursor: string | null = null
  do {
    const page: Page<JobEvent> = await apiRequest('/jobs/' + jobId + '/events?after=' + (cursor ?? '0'), {}, token)
    for (const event of page.items) {
      lines.push([
        event.recordNumber, event.occurredAt, event.type, event.severity,
        event.sourceIp, event.destinationIp, event.message,
      ].map(csvCell).join(',') + '\r\n')
    }
    cursor = page.nextCursor
  } while (cursor)
  const file = new Blob(['\ufeff', ...lines], { type: 'text/csv;charset=utf-8' })
  const url = URL.createObjectURL(file)
  const link = document.createElement('a')
  link.href = url
  link.download = 'events-' + jobId + '.csv'
  link.click()
  window.setTimeout(() => URL.revokeObjectURL(url), 1000)
}
