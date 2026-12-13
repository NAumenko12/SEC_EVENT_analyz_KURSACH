import pdfMake, { type PdfReport } from 'pdfmake/build/pdfmake.js'
import fonts from 'pdfmake/build/vfs_fonts.js'
import { jobStatusLabels, severityLabels, type CreatedJob, type Finding } from './types.ts'

pdfMake.addVirtualFileSystem(fonts)

function formatDate(value?: string | null) {
  return value ? new Date(value).toLocaleString('ru-RU') : 'Нет данных'
}

function buildReport(job: CreatedJob, findings: Finding[]): PdfReport {
  const title = 'Отчёт по заданию №' + job.jobNumber
  const content: PdfReport['content'] = [
    { text: title, style: 'title' },
    { text: 'Файл: ' + (job.filename ?? 'Нет данных') },
    { text: 'Статус: ' + jobStatusLabels[job.status] },
    { text: 'Загружен: ' + formatDate(job.createdAt) },
    { text: 'Анализ завершён: ' + formatDate(job.finishedAt) },
    { text: 'Обработано записей: ' + job.processedRecords + ' · Событий: ' + job.eventsCreated + ' · Находок: ' + job.findingsCreated },
  ]
  if (job.sha256) {
    content.push({ text: 'SHA-256: ' + job.sha256 })
  }

  if (job.capture) {
    const capture = job.capture
    content.push({ text: 'Сводка по захвату', style: 'section' })
    content.push({ text: 'Пакетов прочитано: ' + capture.packets })
    if (capture.firstPacket && capture.lastPacket) {
      content.push({ text: 'Период: ' + formatDate(capture.firstPacket) + ' - ' + formatDate(capture.lastPacket) })
    }
    if (capture.complete) {
      content.push({ text: 'TCP: ' + capture.tcp + ' · UDP: ' + capture.udp + ' · Обрезано при захвате: ' + capture.truncated })
    } else {
      content.push({ text: 'Разбивка по протоколам для этого старого задания недоступна.' })
    }
  }

  content.push({ text: 'Что обнаружено', style: 'section' })
  if (findings.length === 0) {
    content.push({ text: 'Подозрительная активность не обнаружена.' })
  }
  for (const finding of findings) {
    content.push({ text: finding.title, style: 'finding' })
    content.push({ text: 'Критичность: ' + (severityLabels[finding.severity] ?? finding.severity) })
    content.push({ text: finding.description.replaceAll('→', '->') })
    content.push({ text: 'Источник: ' + (finding.sourceIp?.replace(/\/32$/, '') ?? 'Не указан') })
    content.push({ text: 'Период: ' + formatDate(finding.firstSeen) + ' - ' + formatDate(finding.lastSeen) })
    content.push({ text: 'Связанных событий: ' + finding.relatedEvents })
    content.push({ text: 'Что делать: ' + (finding.recommendation ?? 'Проверить указанные события вручную.') })
  }
  return {
    pageSize: 'A4',
    pageMargins: [42, 42, 42, 44],
    info: { title },
    defaultStyle: { fontSize: 11, color: '#17232e' },
    styles: {
      title: { fontSize: 20, bold: true, margin: [0, 0, 0, 14] },
      section: { fontSize: 14, bold: true, margin: [0, 16, 0, 6] },
      finding: { fontSize: 12, bold: true, margin: [0, 9, 0, 3] },
    },
    content,
    footer: (page, pages) => ({ text: page + ' / ' + pages, alignment: 'center', fontSize: 9 }),
  }
}

export function createReportPdf(job: CreatedJob, findings: Finding[]) {
  return pdfMake.createPdf(buildReport(job, findings)).getBlob()
}

export async function downloadReportPdf(job: CreatedJob, findings: Finding[]) {
  const file = await createReportPdf(job, findings)
  const url = URL.createObjectURL(file)
  const link = document.createElement('a')
  link.href = url
  link.download = 'report-' + job.jobNumber + '.pdf'
  document.body.append(link)
  link.click()
  link.remove()
  window.setTimeout(() => URL.revokeObjectURL(url), 1000)
}
