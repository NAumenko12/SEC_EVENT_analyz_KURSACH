import assert from 'node:assert/strict'
import { writeFile } from 'node:fs/promises'
import { createReportPdf, downloadReportPdf } from '../../frontend/src/jobs/reportPdf.ts'

const timestamp = '2026-11-28T12:00:00Z'
const job = {
  jobId: 8, uploadId: 6, status: 'completed', progress: 100,
  processedRecords: 37, eventsCreated: 37, findingsCreated: 1, errorMessage: null,
  filename: 'учебный-захват.pcap', createdAt: timestamp, finishedAt: timestamp,
  sha256: 'a'.repeat(64),
  capture: {
    packets: 37, tcp: 16, udp: 6, truncated: 1, complete: true,
    firstPacket: timestamp, lastPacket: timestamp,
  },
}
const finding = {
  id: 1, title: 'Возможное UDP-сканирование', severity: 'medium',
  description: 'Получены ответы ICMP «порт недоступен».',
  sourceIp: '192.0.2.10/32', firstSeen: timestamp, lastSeen: timestamp,
  relatedEvents: 10, recommendation: 'Сверить со штатной диагностикой.',
}

const file = await createReportPdf(job, [finding])
const content = Buffer.from(await file.arrayBuffer())
assert.equal(file.type, 'application/pdf')
assert.equal(content.subarray(0, 5).toString(), '%PDF-')
if (process.argv[2]) {
  await writeFile(process.argv[2], content, { flag: 'wx' })
}

let clicked = false
let removed = false
const anchor = {
  click() { clicked = true },
  remove() { removed = true },
}
globalThis.document = {
  createElement(tag) {
    assert.equal(tag, 'a')
    return anchor
  },
  body: { append(element) { assert.equal(element, anchor) } },
}
globalThis.window = { setTimeout(callback) { callback() } }
await downloadReportPdf(job, [finding])
assert.equal(anchor.download, 'report-8.pdf')
assert.match(anchor.href, /^blob:/)
assert.equal(clicked, true)
assert.equal(removed, true)
console.log('PDF: файл формируется и передаётся на скачивание без печати')
