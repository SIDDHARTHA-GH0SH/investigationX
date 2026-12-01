import { createRoot } from 'react-dom/client';
import { initPwaInstallStore } from './utils/pwaInstallStore';
import App from './App.tsx';
import './index.css';

// Initialize centralized PWA install capture immediately on app boot
initPwaInstallStore();

// Register lightweight zero-cache service worker on secure origins (HTTPS / localhost)
if (
  typeof window !== 'undefined' &&
  'serviceWorker' in navigator &&
  (window.isSecureContext || window.location.hostname === 'localhost')
) {
  window.addEventListener(
    'load',
    () => {
      navigator.serviceWorker.register('/sw.js', { scope: '/' }).catch(() => {
        // Silently ignore registration failure inside restricted preview iframes
      });
    },
    { once: true }
  );
}

createRoot(document.getElementById('root')!).render(<App />);
