import { useCallback, useMemo, useState } from 'react';
import { Navigate, Route, Routes, useNavigate } from 'react-router-dom';
import type { Scan } from '../shared/types';
import { Layout } from './components/Layout';
import { ScanModal } from './components/ScanModal';
import { Check, CircleAlert, Info, X } from 'lucide-react';
import { AppActionsContext, type ScanPrefill, type ToastKind } from './lib/app-context';
import { Overview } from './pages/Overview';
import { Assets } from './pages/Assets';
import { AssetDetail } from './pages/AssetDetail';
import { Discovery } from './pages/Discovery';
import { Integrations } from './pages/Integrations';
import { Findings } from './pages/Findings';
import { Reports } from './pages/Reports';

interface ToastItem { id: number; message: string; kind: ToastKind }

export default function App() {
  const navigate = useNavigate();
  const [scanModal, setScanModal] = useState<{ open: boolean; prefill?: ScanPrefill; key: number }>({ open: false, key: 0 });
  const [toasts, setToasts] = useState<ToastItem[]>([]);
  const [refreshTick, setRefreshTick] = useState(0);

  const bumpRefresh = useCallback(() => setRefreshTick((t) => t + 1), []);

  const toast = useCallback((message: string, kind: ToastKind = 'success') => {
    const id = Date.now() + Math.random();
    setToasts((prev) => [...prev, { id, message, kind }].slice(-4));
    window.setTimeout(() => setToasts((prev) => prev.filter((t) => t.id !== id)), 4800);
  }, []);

  const openScan = useCallback((prefill?: ScanPrefill) => {
    setScanModal((prev) => ({ open: true, prefill, key: prev.key + 1 }));
  }, []);

  const closeScan = useCallback(() => setScanModal((prev) => ({ ...prev, open: false })), []);

  const handleScanCreated = useCallback((scan: Scan) => {
    setScanModal((prev) => ({ ...prev, open: false }));
    bumpRefresh();
    toast(scan.mode === 'demo' ? 'Demo scan started — results are simulated.' : 'Live scan started.', 'success');
    navigate(`/discovery?scan=${scan.id}`);
  }, [bumpRefresh, navigate, toast]);

  const actions = useMemo(() => ({ openScan, toast, refreshTick, bumpRefresh }), [openScan, toast, refreshTick, bumpRefresh]);

  return (
    <AppActionsContext.Provider value={actions}>
      <Routes>
        <Route element={<Layout />}>
          <Route index element={<Overview />} />
          <Route path="assets" element={<Assets />} />
          <Route path="assets/:id" element={<AssetDetail />} />
          <Route path="discovery" element={<Discovery />} />
          <Route path="integrations" element={<Integrations />} />
          <Route path="findings" element={<Findings />} />
          <Route path="reports" element={<Reports />} />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Route>
      </Routes>
      <ScanModal key={scanModal.key} open={scanModal.open} prefill={scanModal.prefill} onClose={closeScan} onCreated={handleScanCreated} />

      <div className="toast-viewport" aria-live="polite" aria-atomic="false">
        {toasts.map((t) => (
          <div key={t.id} className={`toast toast--${t.kind}`} role="status">
            <span className="toast__icon">{t.kind === 'success' ? <Check size={15} /> : t.kind === 'error' ? <CircleAlert size={15} /> : <Info size={15} />}</span>
            <span className="toast__message">{t.message}</span>
            <button type="button" className="toast__close" onClick={() => setToasts((prev) => prev.filter((x) => x.id !== t.id))} aria-label="Dismiss"><X size={14} /></button>
          </div>
        ))}
      </div>
    </AppActionsContext.Provider>
  );
}
