export type Tab = 'upload' | 'history' | 'report'

export type Route = {
  tab: Tab
  jobNumber: number | null
}

export function readRoute(): Route {
  const hash = window.location.hash
  const job = /^#\/jobs\/([1-9]\d{0,8})$/.exec(hash)
  if (job) return { tab: 'report', jobNumber: Number(job[1]) }
  if (hash === '#/history') return { tab: 'history', jobNumber: null }
  return { tab: 'upload', jobNumber: null }
}

export function goTo(tab: Tab, jobNumber: number | null = null) {
  if (tab === 'report' && jobNumber !== null) {
    window.location.hash = '/jobs/' + jobNumber
  } else {
    window.location.hash = tab === 'history' ? '/history' : '/upload'
  }
}

export function clearRoute() {
  window.history.replaceState(null, '', window.location.pathname + window.location.search)
}
