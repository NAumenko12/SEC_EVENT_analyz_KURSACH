// Простые контурные значки 16×16 для меню и панели команд.
// Рисуются линией текущего цвета текста, поэтому окрашиваются через CSS.
const paths = {
  menu: 'M2.5 4h11M2.5 8h11M2.5 12h11',
  upload: 'M8 11V2M4.5 5.5 8 2l3.5 3.5M2.5 14h11',
  history: 'M2.5 4h11M2.5 8h11M2.5 12h7',
  report: 'M8 1.5 2.5 3.5v4c0 3.5 2.4 5.9 5.5 7 3.1-1.1 5.5-3.5 5.5-7v-4z',
  download: 'M8 2v9M4.5 7.5 8 11l3.5-3.5M2.5 14h11',
  refresh: 'M13 8a5 5 0 1 1-1.5-3.5M13 2v3h-3',
  signout: 'M6 2.5H3v11h3M10.5 5l3 3-3 3M13.5 8h-7',
}

export type IconName = keyof typeof paths

export function Icon({ name }: { name: IconName }) {
  return (
    <svg className="icon" viewBox="0 0 16 16" aria-hidden="true">
      <path d={paths[name]} />
    </svg>
  )
}
