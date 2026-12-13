export type Page<T> = { items: T[]; nextCursor: string | null }

type JobStatus = 'queued' | 'processing' | 'completed' | 'failed' | 'cancelled'

export type CaptureSummary = {
  packets: number
  tcp: number
  udp: number
  truncated: number
  complete: boolean
  firstPacket: string
  lastPacket: string
}

export type CreatedJob = {
  jobNumber: number
  status: JobStatus
  progress: number
  processedRecords: number
  eventsCreated: number
  findingsCreated: number
  errorMessage: string | null
  filename?: string
  sha256?: string
  createdAt?: string
  finishedAt?: string | null
  capture?: CaptureSummary
}

export type JobResponse = Omit<CreatedJob, 'jobNumber'> & { number: number }

export type Finding = {
  number: number
  title: string
  severity: string
  description: string
  sourceIp: string | null
  firstSeen: string
  lastSeen: string
  recommendation: string | null
  relatedEvents: number
}

export type HistoryJob = {
  number: number
  filename: string
  sourceType: string
  status: string
  createdAt: string
}

export type JobEvent = {
  occurredAt: string
  type: string
  severity: string
  sourceIp: string
  destinationIp: string
  message: string
  recordNumber: number
}

export const jobStatusLabels: Record<string, string> = {
  queued: 'Ожидает обработки',
  processing: 'Анализируется',
  completed: 'Завершено',
  failed: 'Ошибка',
  cancelled: 'Отменено',
}

export const severityLabels: Record<string, string> = {
  info: 'Информация',
  low: 'Низкий',
  medium: 'Средний',
  high: 'Высокий',
  critical: 'Критический',
}

export const eventLabels: Record<string, string> = {
  failed_ssh_login: 'Неудачный вход SSH',
  invalid_user_login: 'Неизвестный пользователь',
  successful_ssh_login: 'Успешный вход SSH',
  sudo_command: 'Команда sudo',
  web_request: 'HTTP-запрос',
  network_packet: 'Сетевой пакет',
  ids_alert: 'Срабатывание Suricata',
}
