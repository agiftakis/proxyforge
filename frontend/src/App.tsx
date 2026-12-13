import { useCallback, useState } from 'react'
import { getRawRequest, type RawRequest } from './api/repeater'
import { ConfirmDialog } from './components/ConfirmDialog'
import { Sidebar, type Section } from './components/Sidebar'
import { HistoryScreen } from './features/history/HistoryScreen'
import { RepeaterScreen } from './features/repeater/RepeaterScreen'
import { isDraftEdited, useRepeater } from './hooks/useRepeater'
import { useUpstreamCerts } from './hooks/useUpstreamCerts'

function App() {
  const [section, setSection] = useState<Section>('history');
  // Held here so Repeater keeps its request and response while other screens are open.
  const repeater = useRepeater();
  const { draft, open } = repeater;
  // A request waiting for the user to confirm it may replace an edited one.
  const [pending, setPending] = useState<RawRequest | null>(null);
  // The proxy's certificate setting, shown in the sidebar and in Proxy History.
  const upstreamCerts = useUpstreamCerts();

  const openInRepeater = useCallback((raw: RawRequest) => {
    open(raw);
    setSection('repeater');
  }, [open]);

  // Rejects with the reason if the request can't be sent to Repeater.
  const sendToRepeater = useCallback(async (id: number) => {
    const raw = await getRawRequest(id);
    if (draft && isDraftEdited(draft)) setPending(raw);
    else openInRepeater(raw);
  }, [draft, openInRepeater]);

  // Both screens stay mounted, so history keeps updating and keeps its selection.
  return (
    <div className="flex h-full">
      <Sidebar active={section} onSelect={setSection} upstreamCerts={upstreamCerts} />
      <main className="flex min-w-0 flex-1 flex-col">
        <div className={section === 'history' ? 'contents' : 'hidden'}>
          <HistoryScreen onSendToRepeater={sendToRepeater} ignoringCertErrors={upstreamCerts.ignoring} />
        </div>
        <div className={section === 'repeater' ? 'contents' : 'hidden'}>
          <RepeaterScreen repeater={repeater} active={section === 'repeater'} onOpenHistory={() => setSection('history')} />
        </div>
      </main>

      {pending && (
        <ConfirmDialog
          title="Replace the request in Repeater?"
          message="Your edits will be lost."
          confirmLabel="Replace"
          onConfirm={async () => openInRepeater(pending)}
          onClose={() => setPending(null)}
        />
      )}
    </div>
  )
}

export default App
