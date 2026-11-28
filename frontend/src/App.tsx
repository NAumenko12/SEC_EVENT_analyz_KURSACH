import { useCallback, useEffect, useState } from 'react'
import type { FormEvent } from 'react'
import { apiRequest } from './api/client'
import { AuthScreen } from './auth/AuthScreen'
import type { AuthSession } from './auth/types'
import { JobHistory } from './jobs/JobHistory'
import { JobEvents } from './jobs/JobEvents'
import { exportEvents } from './jobs/jobExport'
import { JobReport } from './jobs/JobReport'
import { UploadForm } from './jobs/UploadForm'
import type { CreatedJob, Finding, HistoryJob, JobResponse } from './jobs/types'
import './App.css'

type SourceType = {
  code: string
  name: string
  description: string | null
}


type AnalyzerAppProps = {
  session: AuthSession
  onLogout: () => void
}

function AnalyzerApp({ session, onLogout }: AnalyzerAppProps) {
  const [sourceTypes, setSourceTypes] = useState<SourceType[]>([])
  const [isLoading, setIsLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [selectedFile, setSelectedFile] = useState<File | null>(null)
  const [isUploading, setIsUploading] = useState(false)
  const [uploadError, setUploadError] = useState<string | null>(null)
  const [statusError, setStatusError] = useState<string | null>(null)
  const [statusRetry, setStatusRetry] = useState(0)
  const [createdJob, setCreatedJob] = useState<CreatedJob | null>(null)
  const [historyVersion, setHistoryVersion] = useState(0)
  const [historyError, setHistoryError] = useState('')
  const [isOpening, setIsOpening] = useState(false)
  const [findingId, setFindingId] = useState<number | null>(null)
  const [isExporting, setIsExporting] = useState(false)
  const [exportError, setExportError] = useState('')
  const [tab, setTab] = useState<'upload' | 'history' | 'report'>('upload')
  const [findings, setFindings] = useState<Finding[]>([])
  const [findingsError, setFindingsError] = useState<string | null>(null)
  const [loadedFindingsJobId, setLoadedFindingsJobId] = useState<number | null>(null)
  const completedJobId =
    createdJob?.status === 'completed' ? createdJob.jobId : null

  const loadSourceTypes = useCallback(async () => {
    setIsLoading(true)
    setError(null)

    try {
      const data = await apiRequest<SourceType[]>(
        '/source-types',
        {},
        session.token,
      )
      setSourceTypes(data.filter((sourceType) => ['auth_log', 'pcap', 'suricata_eve'].includes(sourceType.code)))
    } catch (requestError) {
      const message =
        requestError instanceof Error
          ? requestError.message
          : 'Неизвестная ошибка'
      setError(message)
      setSourceTypes([])
    } finally {
      setIsLoading(false)
    }
  }, [session.token])

  useEffect(() => {
    // Первый запрос синхронизирует экран с внешним Drogon API.
    // oxlint-disable-next-line react/set-state-in-effect
    void loadSourceTypes()
  }, [loadSourceTypes])

  useEffect(() => {
    if ( !createdJob || createdJob.status === 'completed' || createdJob.status === 'failed' || createdJob.status === 'cancelled') {
      return
    }

    let cancelled = false
    const timer = window.setTimeout(async () => {
      try {
        const body = await apiRequest<JobResponse>(
          `/jobs/${createdJob.jobId}`,
          {},
          session.token,
        )
        if (!cancelled) {
          setCreatedJob({ ...body, jobId: body.id })
        }
      } catch (requestError) {
        if (!cancelled) {
          setStatusError(
            requestError instanceof Error
              ? requestError.message
              : 'Не удалось получить состояние задания',
          )
        }
      }
    }, 800)

    return () => {
      cancelled = true
      window.clearTimeout(timer)
    }
  }, [createdJob, session.token, statusRetry])

  useEffect(() => {
    if (completedJobId === null) return
    let cancelled = false
    void apiRequest<Finding[]>(
      '/jobs/' + completedJobId + '/findings', {}, session.token,
    ).then((items) => {
      if (!cancelled) {
        setFindings(items)
        setLoadedFindingsJobId(completedJobId)
      }
    }).catch((requestError) => {
      if (!cancelled) {
        setFindingsError(requestError instanceof Error ? requestError.message
          : 'Не удалось получить результаты')
      }
    })
    return () => { cancelled = true }
  }, [completedJobId, session.token])

  function clearResult() {
    setStatusError(null)
    setCreatedJob(null)
    setFindings([])
    setFindingsError(null)
    setLoadedFindingsJobId(null)
    setFindingId(null)
    setExportError('')
  }

  async function openJob(job: HistoryJob) {
    setIsOpening(true)
    setHistoryError('')
    clearResult()
    try {
      const body = await apiRequest<JobResponse>('/jobs/' + job.id, {}, session.token)
      setCreatedJob({ ...body, jobId: body.id })
      setTab('report')
    } catch (reason) {
      setHistoryError(reason instanceof Error ? reason.message : 'Не удалось открыть задание')
    } finally {
      setIsOpening(false)
    }
  }

  const filename = selectedFile?.name.toLowerCase() ?? ''
  let sourceType = 'auth_log'
  if (filename.endsWith('.pcap')) {
    sourceType = 'pcap'
  } else if (/\.(json|jsonl)$/.test(filename)) {
    sourceType = 'suricata_eve'
  }
  const canAnalyze = sourceTypes.some((source) => source.code === sourceType)

  const handleUpload = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault()
    if (!canAnalyze || !selectedFile) {
      setUploadError('Выберите файл поддерживаемого формата')
      return
    }
    setIsUploading(true)
    setUploadError(null)
    clearResult()

    const formData = new FormData()
    formData.append('source_type', sourceType)
    formData.append('file', selectedFile)

    try {
      const body = await apiRequest<Pick<
        CreatedJob,
        'uploadId' | 'jobId' | 'status'
      >>('/uploads', { method: 'POST', body: formData }, session.token)

      setCreatedJob({
        ...body,
        progress: 0,
        processedRecords: 0,
        eventsCreated: 0,
        findingsCreated: 0,
        errorMessage: null,
        filename: selectedFile.name,
      })
      setHistoryVersion((version) => version + 1)
      setTab('report')
    } catch (requestError) {
      setUploadError(
        requestError instanceof Error
          ? requestError.message
          : 'Неизвестная ошибка загрузки',
      )
    } finally {
      setIsUploading(false)
    }
  }

  async function downloadCsv(jobId: number) {
    setIsExporting(true)
    setExportError('')
    try {
      await exportEvents(jobId, session.token)
    } catch (reason) {
      setExportError(reason instanceof Error ? reason.message : 'Не удалось выгрузить события')
    } finally {
      setIsExporting(false)
    }
  }

  return (
    <div className="app-shell">
      <header className="site-header">
        <div className="header-content">
          <strong>Security Event Analyzer</strong>
          <div className="user-controls">
            <span>{session.user.username}</span>
            <button type="button" onClick={() => {
              void apiRequest<void>('/auth/logout', { method: 'POST' }, session.token)
                .catch(() => undefined)
                .finally(onLogout)
            }}>Выйти</button>
          </div>
        </div>
      </header>
      <main className="content">
        <h1 className="no-print">Анализ событий безопасности</h1>
        <nav className="user-controls no-print job-navigation" aria-label="Разделы">
          <button type="button" aria-pressed={tab === 'upload'} onClick={() => setTab('upload')}>Загрузка</button>
          <button type="button" aria-pressed={tab === 'history'} onClick={() => setTab('history')}>История</button>
          <button type="button" aria-pressed={tab === 'report'} disabled={!createdJob} onClick={() => setTab('report')}>Текущее задание</button>
        </nav>
        {tab === 'history' && <>
          {historyError && <p role="alert">{historyError}</p>}
          <JobHistory key={historyVersion} token={session.token} onOpen={(job) => void openJob(job)} disabled={isOpening || isUploading || isExporting} />
        </>}
        <UploadForm
          hidden={tab !== 'upload'}
          sourceCount={sourceTypes.length}
          isLoading={isLoading}
          error={error}
          canSubmit={canAnalyze && selectedFile !== null}
          isUploading={isUploading}
          isBusy={isOpening || isExporting}
          uploadError={uploadError}
          onFile={(file, message) => {
            setSelectedFile(file)
            setUploadError(message)
          }}
          onRetry={() => void loadSourceTypes()}
          onUpload={(event) => void handleUpload(event)}
        />

        {tab === 'report' && createdJob && (
          <JobReport
            createdJob={createdJob}
            findings={findings}
            findingsError={findingsError}
            loadedFindingsJobId={loadedFindingsJobId}
            statusError={statusError}
            exportError={exportError}
            isExporting={isExporting}
            onDownload={(id) => void downloadCsv(id)}
            onRetryStatus={() => {
              setStatusError(null)
              setStatusRetry((attempt) => attempt + 1)
            }}
            onShowFinding={(id) => {
              setFindingId(id)
              document.getElementById('events-panel')?.scrollIntoView({ block: 'start' })
            }}
          />
        )}
        {tab === 'report' && completedJobId !== null && (
          <div id="events-panel" className="no-print">
            <JobEvents key={completedJobId + ':' + findingId} jobId={completedJobId} token={session.token} findingId={findingId} clearFinding={() => setFindingId(null)} />
          </div>
        )}
      </main>
    </div>
  )
}

function App() {
  const [session, setSession] = useState<AuthSession | null>(null)

  if (session === null) {
    return <AuthScreen onAuthenticated={setSession} />
  }
  return <AnalyzerApp session={session} onLogout={() => setSession(null)} />
}

export default App
