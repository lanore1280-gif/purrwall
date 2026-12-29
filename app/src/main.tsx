import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import { HashRouter } from 'react-router'
import '@fontsource-variable/manrope'
import './index.css'
import App from './App.tsx'

declare global {
  interface Window {
    PurrwallMount?: (element: HTMLElement) => void
    __purrwallManualMount?: boolean
  }
}

window.PurrwallMount = (element: HTMLElement) => {
  createRoot(element).render(
    <StrictMode>
      <HashRouter>
        <App />
      </HashRouter>
    </StrictMode>,
  )
}

if (!window.__purrwallManualMount) {
  const mount = document.getElementById('purrwall-root') ?? document.getElementById('root')!
  window.PurrwallMount(mount)
}
