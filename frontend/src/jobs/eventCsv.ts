import { csvCell } from './csvCell.ts'
import { eventLabels, severityLabels, type JobEvent } from './types.ts'

export const eventCsvHeader = 'Номер,Время,Тип,Критичность,Источник,Назначение,Описание\r\n'

export function eventCsvLine(event: JobEvent) {
  return [
    event.recordNumber, event.occurredAt,
    eventLabels[event.type] ?? event.type, severityLabels[event.severity] ?? event.severity,
    event.sourceIp, event.destinationIp, event.message,
  ].map(csvCell).join(',') + '\r\n'
}
