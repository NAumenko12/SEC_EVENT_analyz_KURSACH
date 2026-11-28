export function csvCell(value: string | number) {
  const text = String(value)
  let start = 0
  while (start < text.length && (text.charCodeAt(start) <= 32 || text[start].trim() === '')) {
    start += 1
  }
  const startsLikeFormula = start < text.length && '=+-@＝＋－＠'.includes(text[start])
  const startsLikeControl = text.startsWith('\t') || text.startsWith('\r') || text.startsWith('\n')
  const safe = typeof value === 'string' && (startsLikeFormula || startsLikeControl) ? "'" + text : text
  return '"' + safe.replaceAll('"', '""') + '"'
}
