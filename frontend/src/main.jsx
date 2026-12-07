import React, { Component } from 'react'
import ReactDOM from 'react-dom/client'
import App from './App.jsx'
import './styles.css'

class DashboardBoundary extends Component {
  state = { error: null }

  static getDerivedStateFromError(error) {
    return { error }
  }

  componentDidCatch(error, info) {
    console.error('Dashboard render failed', error, info.componentStack)
  }

  render() {
    if (this.state.error) {
      return <main className="render-error"><div className="render-error-card"><span className="render-error-kicker">DASHBOARD STARTUP</span><h1>The interface could not render</h1><p>{this.state.error.message || String(this.state.error)}</p><button onClick={() => window.location.reload()}>Reload dashboard</button></div></main>
    }
    return this.props.children
  }
}

const rootElement = document.getElementById('root')
if (!rootElement) throw new Error('Dashboard root element is missing from index.html')
ReactDOM.createRoot(rootElement).render(
  <DashboardBoundary><App /></DashboardBoundary>,
)
