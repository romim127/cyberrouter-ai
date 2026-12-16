import { useEffect, useState } from 'react';

interface SiemSource {
  name: string;
  checked_at?: string;
  last_success_at?: string | null;
  event_count?: number | null;
  error?: string | null;
}

interface SiemEvent {
  id: number;
  source: string;
  timestamp: string;
  severity: string | null;
  message: string;
  primary_model: string;
  escalation_model: string | null;
  should_escalate: boolean;
}

export interface SiemSnapshot {
  events: SiemEvent[];
  sources: SiemSource[];
  total: number;
}

function formatTime(value: string): string {
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString();
}

export default function Siem({ load }: { load: (signal: AbortSignal) => Promise<SiemSnapshot> }) {
  const [snapshot, setSnapshot] = useState<SiemSnapshot>();
  const [error, setError] = useState('');
  const [source, setSource] = useState('');
  const [severity, setSeverity] = useState('');

  useEffect(() => {
    const controller = new AbortController();
    let timer: number | undefined;

    async function refresh() {
      try {
        const data = await load(controller.signal);
        if (controller.signal.aborted) return;
        setSnapshot(data);
        setError('');
      } catch (failure) {
        if (!controller.signal.aborted) setError(String(failure));
      } finally {
        if (!controller.signal.aborted) timer = window.setTimeout(refresh, 15_000);
      }
    }

    void refresh();
    return () => {
      controller.abort();
      window.clearTimeout(timer);
    };
  }, [load]);

  const events = snapshot?.events ?? [];
  const visible = events.filter((event) => (!source || event.source === source) && (!severity || event.severity === severity));

  return (
    <section aria-labelledby="siem-title" className="min-w-0 space-y-5 rounded-2xl border border-carbon-800 bg-carbon-900/75 p-4 sm:p-6">
      <div>
        <h2 id="siem-title" className="text-lg font-semibold text-white">Eventos SIEM</h2>
        <p className="mt-1 text-sm text-carbon-400">Historial local de eventos y decisiones de enrutamiento. Se actualiza cada 15 segundos.</p>
      </div>
      {error && <p role="alert" className="text-sm text-amber-300">{error}{snapshot && ' Se muestran los últimos datos recibidos.'}</p>}
      {!snapshot && !error && <p role="status" className="text-sm text-carbon-400">Cargando el historial SIEM…</p>}
      {snapshot && (
        <>
          <ul aria-label="Estado de las fuentes" className="grid gap-2 sm:grid-cols-3">
            {snapshot.sources.map((item) => (
              <li key={item.name} className="min-w-0 rounded-xl border border-carbon-800 bg-carbon-950 p-3 text-sm">
                <strong className="capitalize text-white">{item.name}</strong>
                <p className={item.error ? 'text-amber-300' : 'text-carbon-300'}>
                  {item.error ? `Error de lectura (${item.error})` : item.checked_at ? `Última lectura: ${item.event_count ?? 0} eventos` : 'Sin lecturas registradas'}
                </p>
                {item.last_success_at && <p className="mt-1 text-xs text-carbon-400">Última lectura correcta: {formatTime(item.last_success_at)}</p>}
              </li>
            ))}
          </ul>
          <div className="flex flex-wrap gap-3 text-sm">
            <label className="flex items-center gap-2 text-carbon-300">
              Fuente
              <select value={source} onChange={(event) => setSource(event.target.value)} className="rounded-lg border border-carbon-700 bg-carbon-950 p-2">
                <option value="">Todas</option>
                {[...new Set([...snapshot.sources.map((item) => item.name), ...events.map((event) => event.source)])].map((name) => <option key={name}>{name}</option>)}
              </select>
            </label>
            <label className="flex items-center gap-2 text-carbon-300">
              Severidad
              <select value={severity} onChange={(event) => setSeverity(event.target.value)} className="rounded-lg border border-carbon-700 bg-carbon-950 p-2">
                <option value="">Todas</option>
                {['BAJA', 'MEDIA', 'ALERTA', 'CRITICA'].map((level) => <option key={level}>{level}</option>)}
              </select>
            </label>
          </div>
          <p className="text-xs text-carbon-400">{visible.length} de {events.length} recientes · {snapshot.total} guardados</p>
          {visible.length === 0 ? (
            <p className="text-sm text-carbon-300">{events.length ? 'No hay eventos con esos filtros.' : 'Todavía no hay eventos guardados.'}</p>
          ) : (
            <ul className="max-h-[65vh] divide-y divide-carbon-800 overflow-auto rounded-xl border border-carbon-800 bg-carbon-950">
              {visible.map((event) => (
                <li key={event.id} className="space-y-1 p-3 [overflow-wrap:anywhere]">
                  <div className="flex flex-wrap gap-x-3 text-xs text-carbon-400">
                    <time dateTime={event.timestamp}>{formatTime(event.timestamp)}</time>
                    <span className="capitalize text-matrix-300">{event.source}</span>
                    <span>{event.severity ?? 'Sin severidad'}</span>
                    {event.should_escalate && <span className="text-amber-300">Escalamiento sugerido</span>}
                  </div>
                  <p className="whitespace-pre-wrap text-sm text-carbon-200">{event.message}</p>
                  <p className="text-xs text-carbon-400">Modelo sugerido: {event.primary_model}{event.should_escalate && event.escalation_model && ` → ${event.escalation_model}`}</p>
                </li>
              ))}
            </ul>
          )}
        </>
      )}
    </section>
  );
}
