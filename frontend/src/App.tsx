import { useCallback, useEffect, useState } from 'react'
import type { FormEvent } from 'react'
import { apiRequest } from './api/client'
import { AuthScreen } from './auth/AuthScreen'
import { forgetToken, readSavedToken, saveToken, SESSION_EXPIRED_EVENT } from './auth/savedSession'
import type { AuthSession, User } from './auth/types'
import { JobHistory } from './jobs/JobHistory'
import { JobEvents } from './jobs/JobEvents'
import { exportEvents } from './jobs/jobExport'
import { JobReport } from './jobs/JobReport'
import { UploadForm } from './jobs/UploadForm'
import type { LogType } from './jobs/UploadForm'
import { clearRoute, goTo, readRoute } from './navigation'
import type { CreatedJob, Finding, JobResponse } from './jobs/types'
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
  const [logType, setLogType] = useState<LogType>('auth_log')
  const [isUploading, setIsUploading] = useState(false)
  const [uploadError, setUploadError] = useState<string | null>(null)
  const [statusError, setStatusError] = useState<string | null>(null)
  const [statusRetry, setStatusRetry] = useState(0)
  const [createdJob, setCreatedJob] = useState<CreatedJob | null>(null)
  const [historyVersion, setHistoryVersion] = useState(0)
  const [reportError, setReportError] = useState('')
  const [openedJobId, setOpenedJobId] = useState<number | null>(null)
  const [isOpening, setIsOpening] = useState(false)
  const [findingId, setFindingId] = useState<number | null>(null)
  const [isExporting, setIsExporting] = useState(false)
  const [exportError, setExportError] = useState('')
  const [route, setRoute] = useState(readRoute)
  const tab = route.tab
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
      setSourceTypes(data.filter((sourceType) => ['auth_log', 'nginx_access', 'pcap', 'suricata_eve'].includes(sourceType.code)))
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
    // Первый запрос синхронизирует экран с серверной частью.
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

  async function openJob(id: number) {
    setOpenedJobId(id)
    setIsOpening(true)
    setReportError('')
    clearResult()
    try {
      const body = await apiRequest<JobResponse>('/jobs/' + id, {}, session.token)
      if (readRoute().jobId === id) setCreatedJob({ ...body, jobId: body.id })
    } catch (reason) {
      if (readRoute().jobId === id) setReportError(reason instanceof Error ? reason.message : 'Не удалось открыть задание')
    } finally {
      setIsOpening(false)
    }
  }

  useEffect(() => {
    const follow = () => setRoute(readRoute())
    window.addEventListener('hashchange', follow)
    return () => window.removeEventListener('hashchange', follow)
  }, [])

  useEffect(() => {
    if (route.jobId === null || route.jobId === openedJobId) return
    // Номер задания из адреса страницы: отчёт загружается заново после обновления.
    // Эффект без списка зависимостей сверяет адрес и открытое задание после каждой отрисовки.
    // oxlint-disable-next-line react/set-state-in-effect
    void openJob(route.jobId)
  })

  const filename = selectedFile?.name.toLowerCase() ?? ''
  const isTextLog = /\.(log|txt)$/.test(filename)
  let sourceType: string = logType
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
    setOpenedJobId(null)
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
      setReportError('')
      setOpenedJobId(body.jobId)
      goTo('report', body.jobId)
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
          <button type="button" aria-pressed={tab === 'upload'} onClick={() => goTo('upload')}>Загрузка</button>
          <button type="button" aria-pressed={tab === 'history'} onClick={() => goTo('history')}>История</button>
          <button type="button" aria-pressed={tab === 'report'} disabled={openedJobId === null} onClick={() => goTo('report', openedJobId)}>Текущее задание</button>
        </nav>
        {tab === 'history' && (
          <JobHistory key={historyVersion} token={session.token} onOpen={(job) => goTo('report', job.id)} disabled={isOpening || isUploading || isExporting} />
        )}
        {tab === 'report' && isOpening && <p role="status">Открываем задание №{openedJobId}…</p>}
        {tab === 'report' && reportError && <p className="upload-message-error" role="alert">Задание №{openedJobId}: {reportError}</p>}
        <UploadForm
          hidden={tab !== 'upload'}
          sourceCount={sourceTypes.length}
          isLoading={isLoading}
          error={error}
          canSubmit={canAnalyze && selectedFile !== null}
          isUploading={isUploading}
          isBusy={isOpening || isExporting}
          uploadError={uploadError}
          isTextLog={isTextLog}
          logType={logType}
          onLogType={setLogType}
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
  const [isRestoring, setIsRestoring] = useState(() => readSavedToken() !== null)

  useEffect(() => {
    const token = readSavedToken()
    if (token === null) return
    let cancelled = false
    void apiRequest<{ user: User }>('/auth/me', {}, token)
      .then((body) => {
        if (!cancelled) setSession({ token, user: body.user })
      })
      .catch(() => {
        if (!cancelled) forgetToken()
      })
      .finally(() => {
        if (!cancelled) setIsRestoring(false)
      })
    return () => { cancelled = true }
  }, [])

  useEffect(() => {
    const expire = () => {
      forgetToken()
      setSession(null)
    }
    window.addEventListener(SESSION_EXPIRED_EVENT, expire)
    return () => window.removeEventListener(SESSION_EXPIRED_EVENT, expire)
  }, [])

  if (isRestoring) {
    return <main className="auth-page"><p role="status">Проверяем вход…</p></main>
  }
  if (session === null) {
    return <AuthScreen onAuthenticated={(created) => {
      saveToken(created.token)
      setSession(created)
    }} />
  }
  return <AnalyzerApp session={session} onLogout={() => {
    forgetToken()
    clearRoute()
    setSession(null)
  }} />
}

export default App
