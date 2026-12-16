import { useEffect, useState } from 'react';
import HostConsole from './HostConsole';

type Decision = { status: string; note: string };
type Incident = {
  id: number; source: string; timestamp: string; collected_at: string;
  severity: string; message: string; decision: Decision | null;
};
type Source = { name: string; last_success_at?: string | null; error?: string | null };
type Agent = 'triaje' | 'revision';
type Analysis = { agent: Agent; model: string; analysis: string };
const checkLabels = {
  system: 'Estado del sistema', network: 'Escuchas TCP', events: 'Eventos recientes',
  local_investigation: 'Playbook de investigación local',
};
type CheckReader = keyof typeof checkLabels;
type CheckReport = {
  task_id: string; host: string; completed_at: string;
  observations: { agent: CheckReader; state: 'current' | 'stale' | 'unavailable'; observed_at: string | null; data: unknown }[];
};
const observationLabels = { current: 'Actual', stale: 'Lectura anterior', unavailable: 'Sin datos' };
type Board = { incidents: Incident[]; sources: Source[]; models: string[]; poll_seconds: number };
type Gateway = <T>(path: string, body?: object, signal?: AbortSignal) => Promise<T>;

const endpoint = '/v1/cyberrouter/help-us';
const inputStyle = 'min-w-0 rounded-lg border border-carbon-700 bg-carbon-950 p-2 text-sm text-carbon-100';
const actionStyle = 'rounded-lg border border-matrix-700 px-3 py-2 text-sm text-matrix-200 hover:bg-matrix-950 disabled:opacity-50';

function IncidentDetail({ incident, models, request, onDecision }: {
  incident: Incident; models: string[]; request: Gateway; onDecision: (decision: Decision) => void;
}) {
  const [agent, setAgent] = useState<Agent>('triaje');
  const [model, setModel] = useState('');
  const [excerpt, setExcerpt] = useState('');
  const [analysis, setAnalysis] = useState<Analysis>();
  const [precedents, setPrecedents] = useState<(Decision & { id: number })[]>([]);
  const [status, setStatus] = useState(incident.decision?.status ?? 'confirmado');
  const [note, setNote] = useState(incident.decision?.note ?? '');
  const [pending, setPending] = useState<'analysis' | 'decision' | 'check'>();
  const [reader, setReader] = useState<CheckReader>('system');
  const [checks, setChecks] = useState<CheckReport[]>();
  const [error, setError] = useState('');

  useEffect(() => {
    const controller = new AbortController();
    void request<(Decision & { id: number })[]>(`${endpoint}/${incident.id}/precedents`, undefined, controller.signal)
      .then(setPrecedents).catch((failure) => { if (!controller.signal.aborted) setError(String(failure)); });
    void request<CheckReport[]>(`${endpoint}/${incident.id}/checks`, undefined, controller.signal)
      .then((reports) => setChecks((current) => current ?? reports))
      .catch((failure) => { if (!controller.signal.aborted) setError(String(failure)); });
    return () => controller.abort();
  }, [incident.id, request]);

  async function runAnalysis() {
    setPending('analysis');
    setError('');
    setAnalysis(undefined);
    try {
      const result = await request<Analysis>(`${endpoint}/${incident.id}/analysis`, { model, agent, evidence: excerpt.trim(), consent: true });
      setAnalysis(result);
    } catch (failure) {
      setError(String(failure));
    } finally {
      setPending(undefined);
    }
  }

  async function saveDecision() {
    setPending('decision');
    setError('');
    try {
      const decision = await request<Decision>(`${endpoint}/${incident.id}/decision`, { status, note: note.trim() });
      onDecision(decision);
    } catch (failure) {
      setError(String(failure));
    } finally {
      setPending(undefined);
    }
  }

  async function runCheck() {
    setPending('check');
    setError('');
    try {
      const reports = await request<CheckReport[]>(`${endpoint}/${incident.id}/checks`, { reader, approved: true });
      setChecks(reports);
    } catch (failure) {
      setError(String(failure));
    } finally {
      setPending(undefined);
    }
  }

  return (
    <article className="min-w-0 space-y-5 rounded-xl border border-carbon-800 bg-carbon-950 p-4 [overflow-wrap:anywhere]">
      <div>
        <h3 className="font-semibold text-white">Incidente #{incident.id} · {incident.source} · {incident.severity}</h3>
        <p className="mt-2 whitespace-pre-wrap text-sm text-carbon-200">{incident.message}</p>
        <p className="mt-1 text-xs text-carbon-400">Detectado: {new Date(incident.collected_at).toLocaleString()}</p>
      </div>
      {precedents.length > 0 && <div>
        <h4 className="text-sm font-semibold text-white">Antecedentes de la misma fuente y regla</h4>
        <ul className="mt-1 space-y-1 text-sm text-carbon-300">
          {precedents.map((item) => <li key={item.id}>#{item.id} · {item.status} · {item.note}</li>)}
        </ul>
      </div>}
      <div className="space-y-2">
        <h4 className="text-sm font-semibold text-white">Agente</h4>
        <div className="grid gap-2 sm:grid-cols-2">
          <select aria-label="Agente" value={agent} onChange={(event) => setAgent(event.target.value as Agent)} className={inputStyle}>
            <option value="triaje">Triaje</option>
            <option value="revision">Revisión</option>
          </select>
          <select aria-label="Modelo NVIDIA" value={model} onChange={(event) => setModel(event.target.value)} className={inputStyle}>
            <option value="">Elegí un modelo</option>
            {models.map((id) => <option key={id}>{id}</option>)}
          </select>
        </div>
        <textarea aria-label="Extracto para NVIDIA" placeholder="Pegá o editá el extracto que querés compartir con NVIDIA" maxLength={4000} rows={3} value={excerpt} onChange={(event) => setExcerpt(event.target.value)} className={`w-full ${inputStyle}`} />
        <button type="button" className={actionStyle} onClick={runAnalysis} disabled={!!pending || !model || !excerpt.trim()}>
          {pending === 'analysis' ? 'Analizando con NVIDIA…' : 'Enviar extracto a NVIDIA'}
        </button>
        {analysis && <div className="space-y-1 rounded-lg border border-carbon-800 p-3 text-sm text-carbon-200">
          <p className="font-semibold capitalize text-matrix-300">{analysis.agent} · {analysis.model}</p>
          <p className="whitespace-pre-wrap">{analysis.analysis}</p>
        </div>}
      </div>
      <div className="space-y-2 border-t border-carbon-800 pt-4">
        <h4 className="text-sm font-semibold text-white">Chequeos del incidente</h4>
        <p className="text-sm text-carbon-400">La lectura se ejecuta en el equipo donde corre CyberRouter.</p>
        <div className="flex flex-wrap gap-2">
          <select aria-label="Lectura local" value={reader} disabled={!!pending} onChange={(event) => setReader(event.target.value as CheckReader)} className={inputStyle}>
            {Object.entries(checkLabels).map(([value, label]) => <option key={value} value={value}>{label}</option>)}
          </select>
          <button type="button" className={actionStyle} disabled={!!pending} onClick={runCheck}>
            {pending === 'check' ? 'Leyendo equipo local…' : 'Autorizar lectura local'}
          </button>
        </div>
        {reader === 'local_investigation' && <p className="text-sm text-carbon-400">
          Lee el estado del sistema, las escuchas TCP y los eventos recientes en paralelo.
        </p>}
        {checks?.map((report) => (
          <div key={report.task_id} className="space-y-1">
            {report.observations.length > 1 && <h5 className="text-sm text-carbon-300">
              Playbook de investigación local · {new Date(report.completed_at).toLocaleString()}
            </h5>}
            {report.observations.map((observation) => (
              <details key={observation.agent} className="rounded-lg border border-carbon-800 p-2 text-sm text-carbon-200">
                <summary className="cursor-pointer">
                  {checkLabels[observation.agent]} · {report.host} · {observationLabels[observation.state]}
                  {' · '}{new Date(observation.observed_at ?? report.completed_at).toLocaleString()}
                </summary>
                {observation.data !== null && (
                  <pre className="mt-2 max-h-64 overflow-auto whitespace-pre-wrap text-xs">{JSON.stringify(observation.data, null, 2)}</pre>
                )}
              </details>
            ))}
          </div>
        ))}
      </div>
      <div className="space-y-2 border-t border-carbon-800 pt-4">
        <h4 className="text-sm font-semibold text-white">Decisión del operador</h4>
        {incident.decision && <p role="status" className="text-sm text-emerald-300">Guardada · {incident.decision.status}</p>}
        <select aria-label="Resultado" value={status} onChange={(event) => setStatus(event.target.value)} className={inputStyle}>
          <option value="confirmado">Incidente confirmado</option>
          <option value="esperado">Actividad esperada</option>
          <option value="descartado">Descartado</option>
        </select>
        <textarea aria-label="Motivo de la decisión" placeholder="Registrá por qué tomaste esta decisión" maxLength={2000} rows={2} value={note} onChange={(event) => setNote(event.target.value)} className={`w-full ${inputStyle}`} />
        <button type="button" className={actionStyle} onClick={saveDecision} disabled={!!pending || !note.trim()}>Guardar decisión</button>
      </div>
      {error && <p role="alert" className="text-sm text-amber-300">{error}</p>}
    </article>
  );
}

export default function HelpUs({ request }: { request: Gateway }) {
  const [board, setBoard] = useState<Board>();
  const [selected, setSelected] = useState<number>();
  const [error, setError] = useState('');
  useEffect(() => {
    const controller = new AbortController();
    let timer: number | undefined;
    async function refresh() {
      try {
        const latest = await request<Board>(endpoint, undefined, controller.signal);
        if (controller.signal.aborted) return;
        setBoard(latest);
        setError('');
      } catch (failure) {
        if (!controller.signal.aborted) setError(String(failure));
      } finally {
        if (!controller.signal.aborted) timer = window.setTimeout(refresh, 3000);
      }
    }
    void refresh();
    return () => { controller.abort(); window.clearTimeout(timer); };
  }, [request]);

  const incident = board?.incidents.find((item) => item.id === selected) ?? board?.incidents[0];
  return (
    <section className="space-y-4" aria-labelledby="help-us-title">
      <div>
        <h2 id="help-us-title" className="text-2xl font-semibold text-white">Help Us</h2>
        <p className="text-sm text-carbon-300">La IA ayuda, pero el humano decide.</p>
      </div>
      <HostConsole models={board?.models ?? []} inspect={(question, model) => request(`${endpoint}/task`, {
        question, model: model || null, consent: !!model,
      })} />
      {error && <p role="alert" className="text-sm text-amber-300">{error}{board && ' Se muestran los últimos datos recibidos.'}</p>}
      {!board && !error && <p role="status">Cargando incidentes…</p>}
      {board && <>
        <p className="text-sm text-carbon-400">{board.poll_seconds ? `Sondeo configurado cada ${board.poll_seconds} s` : 'Recolección automática desactivada'} · Vista actualizada cada 3 s</p>
        <ul aria-label="Estado de las fuentes" className="grid gap-2 sm:grid-cols-3">
          {board.sources.map((source) => {
            const age = source.last_success_at ? (Date.now() - Date.parse(source.last_success_at)) / 1000 : null;
            const delayed = age !== null && board.poll_seconds > 0 && age > board.poll_seconds * 2 + 3;
            return <li key={source.name} className="rounded-lg border border-carbon-800 p-3 text-sm">
              <strong className="capitalize text-white">{source.name}</strong>
              <p className={source.error || delayed ? 'text-amber-300' : 'text-carbon-300'}>
                {source.error ? `Error de lectura (${source.error})` : age === null ? 'Sin lecturas' : delayed ? 'Fuente atrasada' : 'Lectura disponible'}
              </p>
              {source.last_success_at && <p className="text-xs text-carbon-400">Última lectura correcta: {new Date(source.last_success_at).toLocaleString()}</p>}
            </li>;
          })}
        </ul>
        {incident ? <div className="grid items-start gap-4 lg:grid-cols-[minmax(0,1fr)_minmax(0,2fr)]">
          <ul aria-label="Incidentes recientes" className="max-h-[65vh] space-y-2 overflow-auto">
            {board.incidents.map((item) => <li key={item.id}>
              <button type="button" aria-pressed={item.id === incident.id} onClick={() => setSelected(item.id)} className={`w-full rounded-lg border p-3 text-left ${item.id === incident.id ? 'border-matrix-600 bg-matrix-950/40' : 'border-carbon-800 bg-carbon-950'}`}>
                <span className="block text-xs text-matrix-300">#{item.id} · {item.source} · {item.severity} · {item.decision?.status ?? 'pendiente'}</span>
                <span className="mt-1 line-clamp-2 block text-sm text-carbon-200 [overflow-wrap:anywhere]">{item.message}</span>
              </button>
            </li>)}
          </ul>
          <IncidentDetail key={incident.id} incident={incident} models={board.models} request={request} onDecision={(decision) => {
            setBoard((current) => current && ({ ...current, incidents: current.incidents.map((item) => item.id === incident.id ? { ...item, decision } : item) }));
          }} />
        </div> : <p className="rounded-lg border border-carbon-800 p-4 text-sm text-carbon-300">Todavía no hay incidentes de alerta, críticos o marcados para escalamiento.</p>}
      </>}
    </section>
  );
}
