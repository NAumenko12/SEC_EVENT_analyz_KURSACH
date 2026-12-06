export type Tab = 'upload' | 'history' | 'report'

export type Route = {
  tab: Tab
  jobId: number | null
}

export function readRoute(): Route {
  const hash = window.location.hash
  const job = /^#\/jobs\/([1-9]\d{0,8})$/.exec(hash)
  if (job) return { tab: 'report', jobId: Number(job[1]) }
  if (hash === '#/history') return { tab: 'history', jobId: null }
  return { tab: 'upload', jobId: null }
}

export function goTo(tab: Tab, jobId: number | null = null) {
  if (tab === 'report' && jobId !== null) {
    window.location.hash = '/jobs/' + jobId
  } else {
    window.location.hash = tab === 'history' ? '/history' : '/upload'
  }
}

export function clearRoute() {
  window.history.replaceState(null, '', window.location.pathname + window.location.search)
}
