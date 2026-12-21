import { useCallback, useState } from 'react'
import { getRawRequest, type RawRequest } from './api/repeater'
import { ConfirmDialog } from './components/ConfirmDialog'
import { Sidebar, type Section } from './components/Sidebar'
import { HistoryScreen } from './features/history/HistoryScreen'
import { InterceptScreen } from './features/intercept/InterceptScreen'
import { IntruderScreen } from './features/intruder/IntruderScreen'
import { RepeaterScreen } from './features/repeater/RepeaterScreen'
import { ScannerScreen } from './features/scanner/ScannerScreen'
import { useIntercept } from './hooks/useIntercept'
import { useIntruder } from './hooks/useIntruder'
import { isDraftEdited, useRepeater } from './hooks/useRepeater'
import { useActiveScan } from './hooks/useActiveScan'
import { useScanner } from './hooks/useScanner'
import { useUpstreamCerts } from './hooks/useUpstreamCerts'

function App() {
  const [section, setSection] = useState<Section>('history');
  // Held here so Repeater keeps its request and response while other screens are open.
  const repeater = useRepeater();
  const { draft, open } = repeater;
  // Held here too, so paused requests and their drafts survive switching screens.
  const intercept = useIntercept();
  // And Intruder's draft, run and results survive switching screens as well.
  const intruder = useIntruder();
  // The passive scanner's findings, filter and scan state.
  const scanner = useScanner(section === 'scanner');
  // The active scanner's engine, draft and run — also kept here, so a scan
  // keeps running while other screens are open.
  const activeScan = useActiveScan(section === 'scanner');
  // An exchange the Scanner screen asked to show in Proxy History.
  const [historyFocusId, setHistoryFocusId] = useState<number | null>(null);
  // A request waiting for the user to confirm it may replace an edited one.
  const [pending, setPending] = useState<RawRequest | null>(null);
  // The proxy's certificate setting, shown in the sidebar and in Proxy History.
  const upstreamCerts = useUpstreamCerts();

  const openInRepeater = useCallback((raw: RawRequest) => {
    open(raw);
    setSection('repeater');
  }, [open]);

  // Opens a request in Repeater, first asking if it would replace an edited one.
  // It comes from History (by id) or from Intercept (directly).
  const offerToRepeater = useCallback((raw: RawRequest) => {
    if (draft && isDraftEdited(draft)) setPending(raw);
    else openInRepeater(raw);
  }, [draft, openInRepeater]);

  // Rejects with the reason if the request can't be sent to Repeater.
  const sendToRepeater = useCallback(async (id: number) => {
    offerToRepeater(await getRawRequest(id));
  }, [offerToRepeater]);

  // Opens a request as an Intruder base request. Unlike Repeater there is no
  // replace confirmation: an attack draft holds no response worth protecting,
  // and a live run is never replaced (the backend refuses to start over one).
  const sendToIntruder = useCallback(async (id: number) => {
    intruder.open(await getRawRequest(id));
    setSection('intruder');
  }, [intruder.open]);

  // Opens a Scanner finding's example exchange in Proxy History.
  const openExchange = useCallback((id: number) => {
    setHistoryFocusId(id);
    setSection('history');
  }, []);

  // Points Active Scan at a captured exchange and opens the Scanner.
  const sendToActiveScan = useCallback((id: number) => {
    activeScan.applyPreset(id);
    setSection('scanner');
  }, [activeScan.applyPreset]);

  // Every screen stays mounted, so history keeps updating and keeps its selection.
  // Intercept comes last in the DOM, after the screens the e2e suites query by order.
  return (
    <div className="flex h-full">
      <Sidebar
        active={section}
        onSelect={setSection}
        upstreamCerts={upstreamCerts}
        intercept={{ enabled: intercept.settings?.enabled ?? false, paused: intercept.items.length }}
      />
      <main className="flex min-w-0 flex-1 flex-col">
        <div className={section === 'history' ? 'contents' : 'hidden'}>
          <HistoryScreen onSendToRepeater={sendToRepeater} onSendToIntruder={sendToIntruder} onActiveScan={sendToActiveScan} ignoringCertErrors={upstreamCerts.ignoring} focusId={historyFocusId} />
        </div>
        <div className={section === 'repeater' ? 'contents' : 'hidden'}>
          <RepeaterScreen repeater={repeater} active={section === 'repeater'} onOpenHistory={() => setSection('history')} />
        </div>
        <div className={section === 'intercept' ? 'contents' : 'hidden'}>
          <InterceptScreen intercept={intercept} active={section === 'intercept'} onSendToRepeater={offerToRepeater} />
        </div>
        <div className={section === 'intruder' ? 'contents' : 'hidden'}>
          <IntruderScreen intruder={intruder} onOpenHistory={() => setSection('history')} />
        </div>
        <div className={section === 'scanner' ? 'contents' : 'hidden'}>
          <ScannerScreen scanner={scanner} active={activeScan} onOpenExchange={openExchange} />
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
