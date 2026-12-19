import React from 'react'
import { createRoot } from 'react-dom/client'
import App from './App'
import './styles.css'

if (!window.matchMedia?.('(prefers-reduced-motion: reduce)').matches) {
  document.documentElement.classList.add('motion')
}

createRoot(document.getElementById('root') as HTMLElement).render(
  <React.StrictMode>
    <App />
  </React.StrictMode>,
)
