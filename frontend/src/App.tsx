import { useEffect, useState } from 'react'

function App() {
  const [apiStatus, setApiStatus] = useState<string>('checking...')

  useEffect(() => {
    const checkHealth = async () => {
      try {
        const response = await fetch(`${import.meta.env.VITE_API_URL}/api/v1/health`)
        if (response.ok) {
          setApiStatus('connected')
        } else {
          setApiStatus('error')
        }
      } catch (error) {
        setApiStatus('disconnected')
      }
    }

    checkHealth()
    const interval = setInterval(checkHealth, 5000)
    return () => clearInterval(interval)
  }, [])

  return (
    <div className="min-h-screen bg-gradient-to-br from-slate-900 to-slate-950">
      <div className="flex items-center justify-center min-h-screen">
        <div className="text-center">
          <h1 className="text-4xl font-bold text-white mb-4">
            Web Attack Detection System
          </h1>
          <p className="text-xl text-slate-300 mb-8">
            Advanced Threat Detection & Response
          </p>
          
          <div className="bg-slate-800 rounded-lg p-8 max-w-md">
            <div className="mb-4">
              <p className="text-slate-400 mb-2">API Status</p>
              <div className="flex items-center justify-center gap-3">
                <div className={`w-3 h-3 rounded-full ${
                  apiStatus === 'connected' ? 'bg-green-500' : 
                  apiStatus === 'disconnected' ? 'bg-red-500' : 
                  'bg-yellow-500'
                }`}></div>
                <span className="text-white capitalize">{apiStatus}</span>
              </div>
            </div>
            
            <div className="mt-6 pt-6 border-t border-slate-700">
              <p className="text-sm text-slate-400 mb-3">Quick Links</p>
              <div className="space-y-2">
                <a href={`${import.meta.env.VITE_API_URL}/docs`} 
                   target="_blank" 
                   rel="noopener noreferrer"
                   className="block px-4 py-2 bg-blue-600 hover:bg-blue-700 text-white rounded transition">
                  API Documentation
                </a>
                <a href={`${import.meta.env.VITE_API_URL}/api/v1/health`}
                   target="_blank"
                   rel="noopener noreferrer"
                   className="block px-4 py-2 bg-slate-700 hover:bg-slate-600 text-white rounded transition">
                  Health Endpoint
                </a>
              </div>
            </div>
          </div>
          
          <p className="text-slate-500 mt-8 text-sm">
            Phase 1: Foundation Complete | Dashboard coming in Phase 9
          </p>
        </div>
      </div>
    </div>
  )
}

export default App
