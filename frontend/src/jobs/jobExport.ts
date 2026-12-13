import { apiRequest } from '../api/client'
import { type JobEvent, type Page } from './types'
import { eventCsvHeader, eventCsvLine } from './eventCsv'

export async function exportEvents(jobNumber: number, token: string) {
  const lines = [eventCsvHeader]
  let cursor: string | null = null
  do {
    const page: Page<JobEvent> = await apiRequest('/jobs/' + jobNumber + '/events?after=' + (cursor ?? '0'), {}, token)
    for (const event of page.items) {
      lines.push(eventCsvLine(event))
    }
    cursor = page.nextCursor
  } while (cursor)
  const file = new Blob(['\ufeff', ...lines], { type: 'text/csv;charset=utf-8' })
  const url = URL.createObjectURL(file)
  const link = document.createElement('a')
  link.href = url
  link.download = 'events-' + jobNumber + '.csv'
  link.click()
  window.setTimeout(() => URL.revokeObjectURL(url), 1000)
}
