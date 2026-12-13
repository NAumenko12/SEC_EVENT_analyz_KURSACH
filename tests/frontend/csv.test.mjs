import assert from 'node:assert/strict'
import { csvCell } from '../../frontend/src/jobs/csvCell.ts'
import { eventCsvHeader, eventCsvLine } from '../../frontend/src/jobs/eventCsv.ts'

assert.equal(csvCell('ordinary, "message"'), '"ordinary, ""message"""')
assert.equal(csvCell('  =1+1'), '"\'  =1+1"')
assert.equal(csvCell('\tvalue'), '"\'\tvalue"')
assert.equal(csvCell('＠text'), '"\'＠text"')
assert.equal(csvCell(-2), '"-2"')

assert.equal(eventCsvHeader, 'Номер,Время,Тип,Критичность,Источник,Назначение,Описание\r\n')
const line = eventCsvLine({
  recordNumber: 7, occurredAt: '2026-11-21T12:00:00Z', type: 'failed_ssh_login', severity: 'high',
  sourceIp: '203.0.113.42', destinationIp: '', message: 'Failed password for root',
})
assert.equal(line, '"7","2026-11-21T12:00:00Z","Неудачный вход SSH","Высокий","203.0.113.42","","Failed password for root"\r\n')
assert.ok(eventCsvLine({ recordNumber: 1, occurredAt: '', type: 'new_type', severity: 'info', sourceIp: '', destinationIp: '', message: '' })
  .startsWith('"1","","new_type","Информация"'), 'неизвестный тип выгружается как есть')
console.log('CSV: кавычки, разделители, нейтрализация формул и русские подписи проверены')
