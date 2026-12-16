import { useState } from 'react';

type System = { os: string; release: string; boot_at: string; processes: number; running_services?: number };
type Network = { listeners: { address: string; port: number; process?: string | null; pid?: number }[]; total: number };
type Events = { source: string; events: { id: string; timestamp: string; service: string | null; message: string }[] };
type Observation = {
  state: 'current' | 'stale' | 'unavailable';
  observed_at: string | null;
  duration_ms: number;
} & ({ agent: 'system'; data: System | null } | { agent: 'network'; data: Network | null } | { agent: 'events'; data: Events | null });
type Report = {
  host: string; task_id: string; question: string; duration_ms: number;
  completed_at: string; observations: Observation[];
  planner: { name: string; model: string | null };
};
const agents = { system: 'Agente de Sistema', network: 'Agente de Red', events: 'Agente de Eventos' };
const labels = { system: 'Estado del servidor', network: 'Puertos en escucha', events: 'Eventos recientes' };

function localTime(value: string) {
  return new Date(value).toLocaleString();
}

export default function HostConsole({ inspect, models }: {
  inspect: (question: string, model: string) => Promise<Report>; models: string[];
}) {
  const [report, setReport] = useState<Report>();
  const [pending, setPending] = useState(false);
  const [error, setError] = useState('');
  const [question, setQuestion] = useState('estado');
  const [model, setModel] = useState('');

  async function run() {
    setPending(true);
    setError('');
    try {
      setReport(await inspect(question.trim(), model));
    } catch (failure) {
      setError(String(failure));
    } finally {
      setPending(false);
    }
  }

  return (
    <section aria-label="Consola de Help Us" className="min-w-0 overflow-hidden rounded-xl border border-carbon-800 bg-carbon-950">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-carbon-800 bg-carbon-900 px-4 py-3">
        <h3 className="font-mono text-sm font-semibold text-matrix-300">Consola de Help Us</h3>
        <span className="text-xs text-carbon-400">Equipo donde corre el gateway</span>
      </div>
      <div className="max-h-[62vh] space-y-3 overflow-auto p-4 font-mono text-xs text-carbon-300 [overflow-wrap:anywhere]" aria-busy={pending}>
        {!report && !pending && !error && <p>Escribí estado, puertos o eventos. Para una consulta en lenguaje natural, elegí un modelo NVIDIA.</p>}
        {pending && <p role="status">Help Us Senior está preparando y ejecutando las lecturas…</p>}
        {error && <p role="alert" className="text-amber-300">{error}{report && ' Se conserva el informe anterior.'}</p>}
        {report && <>
          <p className="font-semibold text-matrix-300">{report.host} · {localTime(report.completed_at)} · {report.duration_ms} ms</p>
          <p className="text-carbon-400">Tarea {report.task_id.slice(0, 8)} · Coordinó {report.planner.name} · {report.planner.model ?? 'planificación local'}</p>
          <p className="whitespace-pre-wrap text-carbon-200">$ {report.question}</p>
          {report.observations.map((item) => (
            <details key={item.agent} open={item.agent === 'system'} className="rounded-lg border border-carbon-800 p-3">
              <summary className="cursor-pointer text-carbon-100">
                {agents[item.agent]} · {labels[item.agent]} · {item.state === 'current' ? 'Lectura actual' : item.state === 'stale' ? 'Última lectura disponible' : 'Sin datos'} · {item.duration_ms} ms
              </summary>
              <div className="mt-2 space-y-2">
                {item.observed_at && <p className="text-carbon-400">Observado: {localTime(item.observed_at)}</p>}
                {item.agent === 'system' && item.data && <p>{item.data.os} {item.data.release} · Arranque: {localTime(item.data.boot_at)} · {item.data.processes} procesos{item.data.running_services !== undefined && ` · ${item.data.running_services} servicios activos`}</p>}
                {item.agent === 'network' && <>
                  <p className="text-amber-300">Exposición a Internet sin verificar. La escucha local requiere evidencia del borde, como reglas de firewall o NAT, para confirmar alcance externo.</p>
                  {item.data && <>
                    <p>{item.data.listeners.length} de {item.data.total} escuchas TCP</p>
                    <ul className="space-y-1">{item.data.listeners.map((row, index) => <li key={index}>{row.address}:{row.port} · {row.process ?? (row.pid !== undefined ? `PID ${row.pid}` : 'Proceso no visible')}</li>)}</ul>
                  </>}
                </>}
                {item.agent === 'events' && item.data && <>
                  <p>{item.data.source}</p>
                  <ul className="space-y-1">{item.data.events.map((event) => <li key={event.id}>{localTime(event.timestamp)} · {event.service ?? 'Sistema'} · {event.message}</li>)}</ul>
                </>}
              </div>
            </details>
          ))}
        </>}
      </div>
      <form onSubmit={(event) => { event.preventDefault(); if (!pending && question.trim()) void run(); }} className="space-y-2 border-t border-carbon-800 bg-carbon-900 px-4 py-3">
        <div className="flex flex-wrap items-center gap-2">
          <span aria-hidden="true" className="font-mono text-emerald-400">$</span>
          <input aria-label="Tarea para Help Us" value={question} onChange={(event) => setQuestion(event.target.value)}
            placeholder="¿Qué querés revisar en este servidor?" maxLength={800}
            className="min-w-0 flex-1 rounded-lg border border-carbon-700 bg-carbon-950 px-3 py-2 font-mono text-sm text-carbon-100" />
          <button type="submit" disabled={pending || !question.trim()} className="rounded-lg bg-matrix-500 px-3 py-2 text-sm font-semibold text-carbon-950 hover:bg-matrix-400 disabled:opacity-50">
            {pending ? 'Consultando…' : model ? 'Enviar pregunta a NVIDIA' : 'Consultar'}
          </button>
        </div>
        <select aria-label="Planificador" value={model} onChange={(event) => setModel(event.target.value)} className="max-w-full rounded-lg border border-carbon-700 bg-carbon-950 p-2 text-xs text-carbon-200">
          <option value="">Planificación local</option>
          {models.map((id) => <option key={id} value={id}>{id}</option>)}
        </select>
        {model && <p className="text-xs text-carbon-400">NVIDIA recibe el texto de la pregunta. Los resultados de las lecturas quedan en este equipo.</p>}
      </form>
    </section>
  );
}
