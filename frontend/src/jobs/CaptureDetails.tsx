import type { CaptureSummary } from './types'

export function CaptureDetails({ summary }: { summary: CaptureSummary }) {
  return (
    <section aria-labelledby="capture-heading">
      <h3 id="capture-heading">Сводка по захвату</h3>
      <p>Пакетов прочитано: {summary.packets}</p>
      {summary.firstPacket && summary.lastPacket && (
        <p>Период: {new Date(summary.firstPacket).toLocaleString('ru-RU')} — {new Date(summary.lastPacket).toLocaleString('ru-RU')}</p>
      )}
      {summary.complete ? (
        <p>TCP: {summary.tcp} · UDP: {summary.udp} · Обрезано при захвате: {summary.truncated}</p>
      ) : (
        <p>Старый результат: для разбивки по протоколам и обрезанным пакетам загрузите файл заново.</p>
      )}
    </section>
  )
}
