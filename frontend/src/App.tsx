import { useState } from 'react'
import { Sidebar, type Section } from './components/Sidebar'
import { HistoryScreen } from './features/history/HistoryScreen'

function App() {
  const [section, setSection] = useState<Section>('history');

  return (
    <div className="flex h-full">
      <Sidebar active={section} onSelect={setSection} />
      <main className="flex min-w-0 flex-1 flex-col">
        {section === 'history' && <HistoryScreen />}
      </main>
    </div>
  )
}

export default App
