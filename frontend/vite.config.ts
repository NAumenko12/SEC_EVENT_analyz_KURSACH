import react from '@vitejs/plugin-react'
import { defineConfig, loadEnv } from 'vite'

// При разработке Vite пересылает /api серверной части, как nginx на сервере.
// Порт серверной части берётся из .env в корне проекта или из окружения.
export default defineConfig(({ command, mode }) => {
  const env = loadEnv(mode, '..', '')
  if (command === 'serve' && !env.API_PORT) {
    throw new Error('Не задана переменная окружения API_PORT')
  }
  return {
    plugins: [react()],
    server: {
      port: 5173,
      strictPort: true,
      proxy: { '/api': `http://127.0.0.1:${env.API_PORT}` },
    },
  }
})
