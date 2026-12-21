import { useState, useEffect, useCallback } from "react";
import Loading from "./pages/Loading";
import Explorer from "./pages/Explorer";


/**
 * The main application component
 * @constructor
 * @returns App A react component
 */
function App() {
  const [loading, setLoading] = useState(true);
  // The loading screen stays until the app's first data load finishes, so startup is one loading
  // state followed by one ready state.
  const [ready, setReady] = useState(false);
  const [loadingText, setLoadingText] = useState({
    topline: 'Vulnerability analysis is running...',
    details: 'Starting...'
  });

  useEffect(() => {
    if (!loading) return;

    const interval = setInterval(async () => {
      fetch(import.meta.env.VITE_API_URL + "/api/scan/status", {
        mode: 'cors'
      })
      .then(res => res.json())
      .then(data => {
        if (data?.status === 'done') {
          setLoading(false);
          setLoadingText(text => ({ ...text, details: 'Loading data...' }));
          return;
        }
        setLoadingText({
          topline: 'Vulnerability analysis is running...',
          details: data?.message ?? 'Processing...'
        });
      })
      .catch(error => {
        console.error('Error:', error);
        setLoadingText({
          topline: 'Error fetching scan status',
          details: String(error)
        });
      });
    }, 1000);

    // Clean up the interval on unmount
    return () => clearInterval(interval);
  }, [loading]);

  // Until ready, the app loads underneath the loading screen, out of reach of screen readers and the keyboard.
  // Set during commit, so it is never exposed before the attribute applies.
  const appRef = useCallback((element: HTMLDivElement | null) => element?.toggleAttribute('inert', !ready), [ready]);

  // Hand focus to the revealed app: an open dialog (such as the setup popup) or the main content.
  useEffect(() => {
    if (!ready) return;
    const dialog = document.querySelector<HTMLElement>('[role="dialog"][aria-modal="true"]');
    (dialog ?? document.getElementById('main-content'))?.focus();
  }, [ready]);

  return (
    <div className="dark">
      {!ready && (
        <div className="fixed inset-0 z-[200] overflow-auto">
          <Loading
            topline={loadingText.topline}
            details={loadingText.details}
          />
        </div>
      )}
      {!loading && (
        <div ref={appRef}>
          <Explorer onReady={() => setReady(true)} />
        </div>
      )}
    </div>
  );
}

export default App
