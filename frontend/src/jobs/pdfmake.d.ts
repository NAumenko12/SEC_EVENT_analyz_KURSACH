declare module 'pdfmake/build/pdfmake.js' {
  type PdfParagraph = {
    text: string
    style?: 'title' | 'section' | 'finding'
  }

  export type PdfReport = {
    pageSize: 'A4'
    pageMargins: [number, number, number, number]
    info: { title: string }
    defaultStyle: { fontSize: number; color: string }
    styles: Record<string, { fontSize: number; bold: boolean; margin: [number, number, number, number] }>
    content: PdfParagraph[]
    footer: (page: number, pages: number) => { text: string; alignment: 'center'; fontSize: number }
  }

  const pdfMake: {
    addVirtualFileSystem: (fonts: Record<string, string>) => void
    createPdf: (definition: PdfReport) => { getBlob: () => Promise<Blob> }
  }
  export default pdfMake
}

declare module 'pdfmake/build/vfs_fonts.js' {
  const fonts: Record<string, string>
  export default fonts
}
