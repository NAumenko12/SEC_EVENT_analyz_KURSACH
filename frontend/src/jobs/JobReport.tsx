import { useState } from 'react'
import { jobStatusLabels, severityLabels, type CreatedJob, type Finding } from './types'
import { CaptureDetails } from './CaptureDetails'
import { Icon } from '../Icon'

type Props = {
  createdJob: CreatedJob
  findings: Finding[]
  findingsError: string | null
  loadedFindingsJobNumber: number | null
  statusError: string | null
  exportError: string
  isExporting: boolean
  onDownload: (jobNumber: number) => void
  onRetryStatus: () => void
  onShowFinding: (finding: Finding) => void
}

export function JobReport({ createdJob, findings, findingsError, loadedFindingsJobNumber, statusError, exportError, isExporting, onDownload, onRetryStatus, onShowFinding }: Props) {
  const completedJobNumber = createdJob.status === 'completed' ? createdJob.jobNumber : null
  const [isPreparingPdf, setIsPreparingPdf] = useState(false)
  const [pdfError, setPdfError] = useState('')

  async function handlePdfDownload() {
    setIsPreparingPdf(true)
    setPdfError('')
    try {
      const { downloadReportPdf } = await import('./reportPdf')
      await downloadReportPdf(createdJob, findings)
    } catch {
      setPdfError('Не удалось скачать PDF. Попробуйте ещё раз.')
    } finally {
      setIsPreparingPdf(false)
    }
  }

  return (
    <section className="upload-section report-section">
      <h2>Отчёт по заданию №{createdJob.jobNumber}</h2>
      <dl className="report-facts">
        <div><dt>Файл</dt><dd>{createdJob.filename}</dd></div>
        {createdJob.createdAt && <div><dt>Загружен</dt><dd>{new Date(createdJob.createdAt).toLocaleString('ru-RU')}</dd></div>}
        {createdJob.finishedAt && <div><dt>Анализ завершён</dt><dd>{new Date(createdJob.finishedAt).toLocaleString('ru-RU')}</dd></div>}
        {createdJob.sha256 && <div className="report-hash"><dt>SHA-256</dt><dd>{createdJob.sha256}</dd></div>}
      </dl>
      {createdJob.capture && <CaptureDetails summary={createdJob.capture} />}
      {completedJobNumber !== null && (
        <div className="user-controls command-bar no-print">
          <button type="button" data-key="KeyP" title="Клавиша P" disabled={loadedFindingsJobNumber !== completedJobNumber || isPreparingPdf} onClick={() => void handlePdfDownload()}>
            <Icon name="download" /> {isPreparingPdf ? 'Готовим PDF…' : 'Скачать PDF'}
          </button>
          <button type="button" data-key="KeyC" title="Клавиша C" disabled={isExporting} onClick={() => onDownload(completedJobNumber)}>
            <Icon name="download" /> {isExporting ? 'Готовим CSV…' : 'Скачать CSV'}
          </button>
        </div>
      )}
      {exportError && <p className="no-print" role="alert">{exportError}</p>}
      {pdfError && <p className="no-print" role="alert">{pdfError}</p>}
      {createdJob && (
        <div
          className={`upload-message ${
            createdJob.status === 'failed'
              ? 'upload-message-error'
              : 'upload-message-success'
          } status-${createdJob.status}`}
          role="status"
        >
          <strong>
            Задание №{createdJob.jobNumber}: {jobStatusLabels[createdJob.status]}
          </strong>
          <progress className="no-print" max="100" value={createdJob.progress} aria-label="Прогресс анализа" />
          <span>
            Прогресс: {createdJob.progress}% · обработано записей:{' '}
            {createdJob.processedRecords} · создано событий:{' '}
            {createdJob.eventsCreated} · находок: {createdJob.findingsCreated}
          </span>
          {createdJob.errorMessage && <span>{createdJob.errorMessage}</span>}
          {statusError && (
            <div className="upload-message-error">
              <p role="alert">{statusError}</p>
              <button type="button" onClick={onRetryStatus}>Проверить статус снова</button>
            </div>
          )}
        </div>
      )}
      {createdJob?.status === 'completed' && (
        <section className="finding-results" aria-label="Результаты анализа">
          <h2>Что обнаружено</h2>
          <p>Обработано записей: {createdJob.processedRecords}.
            Событий: {createdJob.eventsCreated}.
            Находок: {createdJob.findingsCreated}.</p>
          {findingsError && <p role="alert">{findingsError}</p>}
          {!findingsError && loadedFindingsJobNumber !== completedJobNumber && <p>Загружаем находки…</p>}
          {!findingsError && loadedFindingsJobNumber === completedJobNumber && findings.length === 0 && (
            <p>Подозрительная активность не обнаружена.</p>
          )}
          {loadedFindingsJobNumber === completedJobNumber && findings.map((finding) => (
            <article className={'finding-card severity-' + finding.severity} key={finding.number}>
              <div className="finding-heading">
                <h3>{finding.title}</h3>
                <span className="finding-severity">
                  {severityLabels[finding.severity] ?? finding.severity}
                </span>
              </div>
              <p>{finding.description}</p>
              <dl>
                <div><dt>Источник</dt><dd>{finding.sourceIp?.replace(/\/32$/, '') ?? 'Не указан'}</dd></div>
                <div><dt>Первое событие</dt><dd>{new Date(finding.firstSeen).toLocaleString('ru-RU')}</dd></div>
                <div><dt>Последнее событие</dt><dd>{new Date(finding.lastSeen).toLocaleString('ru-RU')}</dd></div>
                <div><dt>Связанных событий</dt><dd>{finding.relatedEvents}</dd></div>
              </dl>
              <p><strong>Что делать:</strong> {finding.recommendation ?? 'Проверить указанные события вручную.'}</p>
              <button className="no-print" type="button" onClick={() => onShowFinding(finding)}><Icon name="history" /> Связанные события</button>
            </article>
          ))}
        </section>
      )}
    </section>
  )
}
