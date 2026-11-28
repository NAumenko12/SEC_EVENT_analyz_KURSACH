import assert from 'node:assert/strict'
import { csvCell } from '../../frontend/src/jobs/csvCell.ts'

assert.equal(csvCell('ordinary, "message"'), '"ordinary, ""message"""')
assert.equal(csvCell('  =1+1'), '"\'  =1+1"')
assert.equal(csvCell('\tvalue'), '"\'\tvalue"')
assert.equal(csvCell('＠text'), '"\'＠text"')
assert.equal(csvCell(-2), '"-2"')
console.log('CSV: кавычки, разделители и нейтрализация формул проверены')
