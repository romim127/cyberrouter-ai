import { useEffect, useState } from 'react';
import { BookOpen, RefreshCw } from 'lucide-react';

export interface JournalSnapshot {
  source: string;
  limit: number;
  entries: {
    id: string;
    timestamp: string;
    service: string | null;
    level: string | null;
    message: string;
  }[];
}

const REFRESH_MS = 15_000;

export default function Journal({ load }: { load: (signal: AbortSignal) => Promise<JournalSnapshot> }) {
  const [snapshot, setSnapshot] = useState<JournalSnapshot | null>(null);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(true);
  const [refresh, setRefresh] = useState(0);

  useEffect(() => {
    const controller = new AbortController();
    let timer: number | undefined;

    const update = async () => {
      setLoading(true);
      try {
        const data = await load(controller.signal);
        if (controller.signal.aborted) return;
        setSnapshot(data);
        setError('');
      } catch (failure) {
        if (controller.signal.aborted) return;
        setError(failure instanceof Error ? failure.message : String(failure));
      } finally {
        if (!controller.signal.aborted) {
          setLoading(false);
          timer = window.setTimeout(update, REFRESH_MS);
        }
      }
    };

    void update();
    return () => {
      controller.abort();
      window.clearTimeout(timer);
    };
  }, [load, refresh]);

  return (
    <section className="min-w-0 rounded-2xl border border-carbon-800 bg-carbon-900/75 p-4 sm:p-6" aria-labelledby="journal-title">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 id="journal-title" className="flex items-center gap-2 text-lg font-semibold text-white">
            <BookOpen className="h-5 w-5 shrink-0 text-matrix-400" /> Journal de hoy
          </h2>
          <p className="mt-1 text-sm text-carbon-400">Eventos desde la medianoche del equipo. Se actualizan cada 15 segundos con esta pestaña abierta.</p>
        </div>
        <button
          type="button"
          onClick={() => setRefresh((value) => value + 1)}
          disabled={loading}
          className="flex min-h-10 items-center gap-2 rounded-lg border border-carbon-700 px-3 text-sm text-matrix-300 hover:bg-carbon-800 disabled:opacity-60"
        >
          <RefreshCw className={`h-4 w-4 ${loading ? 'animate-spin' : ''}`} />
          Actualizar
        </button>
      </div>
      {error && <p role="alert" className="mt-4 break-words text-sm text-amber-300">{error}{snapshot && ' Se muestran los últimos datos recibidos.'}</p>}
      {!snapshot && loading && <p role="status" className="mt-4 text-sm text-carbon-400">Leyendo el registro local…</p>}
      {snapshot && (
        <>
          <p className="mb-2 mt-4 text-xs text-carbon-400">{snapshot.source} · {snapshot.entries.length} de hasta {snapshot.limit} eventos recientes</p>
          {snapshot.entries.length === 0 ? (
            <p className="text-sm text-carbon-300">Todavía no hay eventos visibles para hoy.</p>
          ) : (
            <ul className="max-h-[65vh] divide-y divide-carbon-800 overflow-auto rounded-xl border border-carbon-800 bg-carbon-950">
              {snapshot.entries.map((entry) => (
                <li key={entry.id} className="min-w-0 px-3 py-2 sm:px-4">
                  <div className="flex flex-wrap gap-x-3 gap-y-1 text-xs [overflow-wrap:anywhere]">
                    <time dateTime={entry.timestamp} className="font-mono text-carbon-400">
                      {new Date(entry.timestamp).toLocaleTimeString()}
                    </time>
                    <span className="text-matrix-300">{entry.service}</span>
                    {entry.level && <span className="text-carbon-400">{entry.level}</span>}
                  </div>
                  <p className="mt-1 whitespace-pre-wrap text-sm text-carbon-200 [overflow-wrap:anywhere]">{entry.message || 'Sin descripción'}</p>
                </li>
              ))}
            </ul>
          )}
        </>
      )}
    </section>
  );
}
