import AccessScreen from "./AccessScreen";
import { useState, useEffect, useRef } from 'react';
import Journal, { type JournalSnapshot } from './Journal';
import Siem, { type SiemSnapshot } from './Siem';
import HelpUs from './HelpUs';
import {
  Shield,
  BookOpen,
  Terminal as TerminalIcon,
  Cpu,
  Sparkles,
  Server,
  Activity,
  CheckCircle2,
  Copy,
  Check,
  Play,
  Layers,
  ArrowRight,
  FileCode2,
  RefreshCw,
  ChevronRight,
  HardDrive,
  Gauge
} from 'lucide-react';

// ── Tipos y datos (idénticos al backend) ──────────────────────────

type ModelTier = 'ultra-light' | 'intermediate' | 'complex';

interface CyberModel {
  id: string;
  nimId: string;
  name: string;
  params: string;
  tier: ModelTier;
  tierLabel: string;
  socRole: string;
  vramLocal: string;
  nimMode: string;
  latency: string;
  contextWindow: string;
  description: string;
  idealFor: string[];
}

interface RecommendationResult {
  title: string;
  primaryModel: CyberModel;
  escalationModel: CyberModel;
  architecturePattern: string;
  reasoning: string[];
  estimatedCostSavings: string;
}

interface TerminalLine {
  id: string;
  type: 'cmd' | 'info' | 'success' | 'warn' | 'alert' | 'ai';
  timestamp: string;
  text: string;
}

type ApiModel = Omit<CyberModel, 'nimId' | 'tierLabel' | 'socRole' | 'vramLocal' | 'nimMode' | 'latency' | 'contextWindow' | 'idealFor'> & {
  nim_id: string;
  catalog_only?: boolean;
  tier_label: string;
  soc_role: string;
  vram_local: string;
  nim_mode: string;
  latency_ms: number;
  context_window: string;
  ideal_for: string[];
};

interface ApiRecommendation {
  title: string;
  primary_model: ApiModel;
  escalation_model: ApiModel;
  architecture_pattern: string;
  reasoning: string[];
  estimated_cost_savings: string;
}

const GATEWAY_URL = (import.meta.env.VITE_GATEWAY_URL || 'http://localhost:8080').replace(/\/+$/, '');

async function gateway<T>(path: string, body?: object, signal?: AbortSignal): Promise<T> {
  const usesNvidia = path === '/v1/chat/completions'
    || path.endsWith('/analysis')
    || (path === '/v1/cyberrouter/help-us/task' && !!(body as { model?: string })?.model);
  const headers: Record<string, string> = {};
  if (usesNvidia) {
    const session = await fetch(GATEWAY_URL + '/v1/cyberrouter/session', {
      method: 'POST',
      headers: { 'X-CyberRouter-Local': '1' },
      signal,
    });
    if (!session.ok) throw new Error(`HTTP ${session.status}: No se pudo iniciar la sesi?n local.`);
    const { token }: { token: string } = await session.json();
    headers.Authorization = `Bearer ${token}`;
  }
  if (body) headers['Content-Type'] = 'application/json';
  const response = await fetch(GATEWAY_URL + path, {
    headers,
    signal,
    ...(body && {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  });
  if (!response.ok) {
    const error = await response.json().catch(() => null);
    const detail = typeof error?.detail === 'string' ? error.detail : response.statusText;
    throw new Error(`HTTP ${response.status}${detail ? `: ${detail}` : ''}`);
  }
  return response.json();
}

const loadJournal = (signal: AbortSignal) => gateway<JournalSnapshot>('/v1/cyberrouter/journal', undefined, signal);
const loadSiem = (signal: AbortSignal) => gateway<SiemSnapshot>('/v1/cyberrouter/events?limit=100', undefined, signal);

function displayModel(model: ApiModel): CyberModel {
  return {
    ...model,
    nimId: model.nim_id,
    tierLabel: model.tier_label,
    socRole: model.soc_role,
    vramLocal: model.vram_local,
    nimMode: model.nim_mode,
    latency: `${model.latency_ms} ms`,
    contextWindow: model.context_window,
    idealFor: model.ideal_for,
  };
}

const QUICK_SCENARIOS = [
  {
    label: 'Monitoreo Nocturno (RTX 3060 / NIM)',
    prompt: 'Tengo un servidor Linux con 16GB RAM y GPU RTX 3060 (12GB VRAM) / o uso API de NVIDIA NIM, y quiero monitorear servidores durante la noche (logs, intentos de intrusión SSH, anomalías de red y alertas automáticas). ¿Qué modelo me conviene?',
  },
  {
    label: 'Auditoría de Malware & Scripts',
    prompt: 'Necesito analizar scripts sospechosos en Bash y PowerShell que aparecen en servidores web y generar reglas Sigma/YARA automáticamente sin instalar modelos pesados en local.',
  },
  {
    label: 'Servidor Modesto sin GPU (CPU 8GB)',
    prompt: 'Solo tengo un VPS Linux con 4 vCPU y 8GB RAM sin GPU dedicada. Quiero filtrar miles de líneas de logs de Nginx y firewall en tiempo real usando mi API key de NVIDIA NIM.',
  },
];

// ── App ────────────────────────────────────────────────────────────

export default function App() {
  const [hasEntered, setHasEntered] = useState(false);
  const [activeTab, setActiveTab] = useState<'advisor' | 'catalog' | 'terminal' | 'journal' | 'siem' | 'help-us'>('advisor');
  const [scenarioInput, setScenarioInput] = useState<string>(QUICK_SCENARIOS[0].prompt);
  const [isAnalyzing, setIsAnalyzing] = useState<boolean>(false);
  const [recommendation, setRecommendation] = useState<RecommendationResult | null>(null);
  const [advisorError, setAdvisorError] = useState('');
  const [gatewayStatus, setGatewayStatus] = useState<'checking' | 'online' | 'offline'>('checking');
  const [models, setModels] = useState<CyberModel[]>([]);
  const [catalogError, setCatalogError] = useState('');
  const [tierFilter, setTierFilter] = useState<'all' | ModelTier>('all');
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const [selectedScriptKey, setSelectedScriptKey] = useState<string>('monitor_ssh');
  const [terminalInput, setTerminalInput] = useState<string>('');
  const [isSimulatingWatch, setIsSimulatingWatch] = useState<boolean>(false);
  const [terminalLines, setTerminalLines] = useState<TerminalLine[]>([]);
  const terminalEndRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    terminalEndRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [terminalLines]);

  const nowTime = () => {
    const d = new Date();
    return d.toTimeString().split(' ')[0];
  };

  const addTerminalLine = (type: TerminalLine['type'], text: string) => {
    setTerminalLines((prev) => [...prev, { id: `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`, type, timestamp: nowTime(), text }]);
  };

  useEffect(() => {
    if (!hasEntered) return;
    const controller = new AbortController();
    void gateway<{ data: ApiModel[] }>('/v1/models', undefined, controller.signal)
      .then(({ data }) => setModels(data.map(displayModel)))
      .catch((error) => {
        if (!controller.signal.aborted) setCatalogError(String(error));
      });
    return () => controller.abort();
  }, [hasEntered]);

  const generarRecomendacion = async (consulta: string) => {
    if (!consulta.trim() || isAnalyzing) return;
    setIsAnalyzing(true);
    setAdvisorError('');
    setRecommendation(null);
    try {
      const result = await gateway<ApiRecommendation>('/v1/cyberrouter/recommend', { task: consulta.trim() });
      setRecommendation({
        title: result.title,
        primaryModel: displayModel(result.primary_model),
        escalationModel: displayModel(result.escalation_model),
        architecturePattern: result.architecture_pattern,
        reasoning: result.reasoning,
        estimatedCostSavings: result.estimated_cost_savings,
      });
    } catch (error) {
      setAdvisorError(String(error));
    } finally {
      setIsAnalyzing(false);
    }
  };

  const runNightWatchSimulation = () => {
    if (isSimulatingWatch) return;
    setIsSimulatingWatch(true);
    addTerminalLine('info', 'Simulación de guardia nocturna.');

    const steps: { delay: number; type: TerminalLine['type']; text: string }[] = [
      { delay: 300, type: 'cmd', text: 'python3 monitor_nocturno_ssh.py --model meta/llama-3.1-8b-instruct --escalate meta/llama-3.3-70b-instruct' },
      { delay: 900, type: 'info', text: '[03:14:02] Leyendo /var/log/auth.log y /var/log/syslog (lote: 42 líneas)...' },
      { delay: 1600, type: 'success', text: '[Llama-3.1-8B | 68ms] 42/42 eventos clasificados como TRÁFICO NORMAL (cron, systemd, ssh keepalive). Descartados.' },
      { delay: 2400, type: 'warn', text: '[03:14:15] Anomalía detectada en lote #19: 18 intentos fallidos SSH para "root" y "ubuntu" desde 185.220.101.44 en 9s.' },
      { delay: 3200, type: 'alert', text: '[Llama-3.1-8B | SEVERIDAD: CRÍTICA] Patrón de fuerza bruta seguido de sesión aceptada en puerto 22. Escalando a Llama-3.3-70B...' },
      { delay: 4200, type: 'ai', text: '[Llama-3.3-70B DFIR] Mapeo MITRE: T1110.001 (Brute Force) + T1078 (Valid Accounts). Acción sugerida: sudo ufw deny from 185.220.101.44 && pkill -u ubuntu' },
      { delay: 4900, type: 'success', text: '[Webhook Telegram] Alerta enviada al administrador de guardia con resumen y comandos de contención.' },
    ];

    steps.forEach((step, idx) => {
      setTimeout(() => {
        addTerminalLine(step.type, step.text);
        if (idx === steps.length - 1) {
          setIsSimulatingWatch(false);
        }
      }, step.delay);
    });
  };

  const handleTerminalCommand = async (e: React.FormEvent) => {
    e.preventDefault();
    const raw = terminalInput.trim();
    if (!raw) return;

    addTerminalLine('cmd', raw);
    setTerminalInput('');

    const lower = raw.toLowerCase();

    if (lower === 'help') {
      addTerminalLine('info', 'Comandos disponibles: status | models | test-nim | deploy-monitor | tail-logs | ask <tu consulta> | clear');
    } else if (lower === 'clear') {
      setTerminalLines([]);
    } else if (lower === 'deploy-monitor' || lower === 'tail-logs') {
      runNightWatchSimulation();
    } else if (lower === 'status' || lower === 'models' || lower === 'test-nim' || lower.startsWith('ask ')) {
      try {
        if (lower === 'status') {
          const result = await gateway<{ version: string; models: number }>('/health');
          setGatewayStatus('online');
          addTerminalLine('success', `Gateway activo | v${result.version} | ${result.models} modelos`);
        } else if (lower === 'models') {
          const { data } = await gateway<{ data: ApiModel[] }>('/v1/models');
          setModels(data.map(displayModel));
          setCatalogError('');
          data.filter((model) => !model.catalog_only).forEach((model) => {
            addTerminalLine('info', `${model.nim_id} [${model.params}]`);
          });
        } else {
          const prompt = lower === 'test-nim' ? 'Responde solo OK.' : raw.slice(4).trim();
          const result = await gateway<{ model: string; choices: { message: { content: string | null } }[] }>(
            '/v1/chat/completions',
            { model: 'cyberrouter', messages: [{ role: 'user', content: prompt }] },
          );
          const answer = result.choices[0]?.message.content;
          if (!answer) throw new Error('El modelo devolvió una respuesta vacía.');
          addTerminalLine('ai', `[${result.model}] ${answer}`);
        }
      } catch (error) {
        if (lower === 'status') setGatewayStatus('offline');
        addTerminalLine('warn', String(error));
      }
    } else {
      addTerminalLine('warn', `Comando no reconocido: "${raw}". Probá con "help", "status", "models", "test-nim" o "deploy-monitor".`);
    }
  };

  const handleCopy = (text: string, id: string) => {
    navigator.clipboard.writeText(text);
    setCopiedId(id);
    setTimeout(() => setCopiedId(null), 2000);
  };

  if (!hasEntered) {
    return (
      <AccessScreen
        endpoint={GATEWAY_URL || window.location.origin}
        checkGateway={(signal) => gateway<{ status: string }>('/health', undefined, signal)}
        onEnter={() => {
          setGatewayStatus('online');
          setHasEntered(true);
        }}
      />
    );
  }

  const filteredModels = tierFilter === 'all' ? models : models.filter((m) => m.tier === tierFilter);

  return (
    <div className="min-h-screen bg-carbon-950 text-carbon-100 font-sans selection:bg-matrix-500/30 selection:text-matrix-200 flex flex-col">
      {/* Header */}
      <header className="sticky top-0 z-30 border-b border-carbon-800/90 bg-carbon-950/90 backdrop-blur-md">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 h-16 flex items-center justify-between gap-3">
          <div className="flex items-center gap-3">
            <div className="w-10 h-10 rounded-xl bg-gradient-to-br from-matrix-500/20 to-emerald-500/20 border border-matrix-500/40 flex items-center justify-center shadow-lg shadow-matrix-500/10">
              <Shield className="w-5 h-5 text-matrix-400" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <span className="font-bold text-base sm:text-lg tracking-tight text-white">
                  CyberRouter <span className="text-matrix-400">AI</span>
                </span>
                <span className="hidden md:inline-flex items-center px-2 py-0.5 rounded text-[11px] font-mono bg-carbon-900 border border-carbon-700 text-carbon-300">
                  NIM Security Gateway
                </span>
              </div>
              <p className="text-[11px] text-carbon-400 hidden sm:block">
                Enrutador Inteligente de Modelos SOC • Compatible OpenAI / NVIDIA NIM
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2 sm:gap-3">
            <div className="flex flex-wrap items-center gap-x-2 px-2 sm:px-3 py-1.5 rounded-lg bg-carbon-900/90 border border-carbon-800 text-xs font-mono">
              <span className="text-carbon-400">Gateway:</span>
              <span role="status" className={gatewayStatus === 'online' ? 'text-emerald-400' : 'text-amber-300'}>
                {gatewayStatus === 'online' ? 'Conectado' : gatewayStatus === 'checking' ? 'Comprobando' : 'Sin conexión'}
              </span>
            </div>
          </div>
        </div>

        {/* Navegación de Pestañas */}
        <div className="max-w-7xl mx-auto px-4 sm:px-6 grid grid-cols-2 gap-1 sm:flex sm:flex-wrap sm:items-center sm:gap-2 border-t border-carbon-900">
          <button
            onClick={() => setActiveTab('advisor')}
            className={`flex items-center gap-2 px-2 py-3 sm:px-4 text-xs sm:text-sm font-medium border-b-2 transition-colors cursor-pointer ${
              activeTab === 'advisor'
                ? 'border-matrix-400 text-matrix-300 bg-matrix-500/5'
                : 'border-transparent text-carbon-400 hover:text-carbon-200'
            }`}
          >
            <Sparkles className="w-4 h-4" />
            <span className="hidden md:inline">Asesor de Arquitectura y Modelos</span>
            <span className="md:hidden">Asesor</span>
          </button>

          <button
            onClick={() => setActiveTab('catalog')}
            className={`flex items-center gap-2 px-2 py-3 sm:px-4 text-xs sm:text-sm font-medium border-b-2 transition-colors cursor-pointer ${
              activeTab === 'catalog'
                ? 'border-matrix-400 text-matrix-300 bg-matrix-500/5'
                : 'border-transparent text-carbon-400 hover:text-carbon-200'
            }`}
          >
            <Layers className="w-4 h-4" />
            <span className="hidden md:inline">Catálogo SOC (3B a 70B+)</span>
            <span className="md:hidden">Catálogo</span>
            <span className="px-1.5 py-0.5 text-[10px] rounded-full bg-carbon-800 text-carbon-300 font-mono">
              {models.length}
            </span>
          </button>

          <button
            onClick={() => setActiveTab('terminal')}
            className={`flex items-center gap-2 px-2 py-3 sm:px-4 text-xs sm:text-sm font-medium border-b-2 transition-colors cursor-pointer ${
              activeTab === 'terminal'
                ? 'border-emerald-400 text-emerald-300 bg-emerald-500/5'
                : 'border-transparent text-carbon-400 hover:text-carbon-200'
            }`}
          >
            <TerminalIcon className="w-4 h-4" />
            <span className="hidden md:inline">Terminal Integrada & Scripts</span>
            <span className="md:hidden">Terminal</span>
          </button>
          <button
            onClick={() => setActiveTab('journal')}
            className={`flex items-center gap-2 px-2 py-3 sm:px-4 text-xs sm:text-sm font-medium border-b-2 transition-colors cursor-pointer ${
              activeTab === 'journal'
                ? 'border-matrix-400 text-matrix-300 bg-matrix-500/5'
                : 'border-transparent text-carbon-400 hover:text-carbon-200'
            }`}
          >
            <BookOpen className="w-4 h-4 shrink-0" />
            Journal
          </button>
          <button
            onClick={() => setActiveTab('siem')}
            className={`flex items-center gap-2 px-2 py-3 sm:px-4 text-xs sm:text-sm font-medium border-b-2 transition-colors cursor-pointer ${
              activeTab === 'siem'
                ? 'border-matrix-400 text-matrix-300 bg-matrix-500/5'
                : 'border-transparent text-carbon-400 hover:text-carbon-200'
            }`}
          >
            <Activity className="w-4 h-4 shrink-0" />
            SIEM
          </button>
          <button type="button" onClick={() => setActiveTab('help-us')} aria-pressed={activeTab === 'help-us'}
            className={`px-2 py-3 text-left text-xs font-medium sm:px-4 sm:text-sm ${activeTab === 'help-us' ? 'border-b-2 border-matrix-400 bg-matrix-500/5 text-matrix-300' : 'text-carbon-400 hover:text-carbon-200'}`}>
            Help Us
          </button>
        </div>
      </header>

      {/* CONTENIDO PRINCIPAL */}
      <main className="flex-1 max-w-7xl w-full mx-auto px-4 sm:px-6 py-6">
        {activeTab === 'journal' && <Journal load={loadJournal} />}
        {activeTab === 'siem' && <Siem load={loadSiem} />}
        {activeTab === 'help-us' && <HelpUs request={gateway} />}
        {activeTab === 'advisor' && (
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
            {/* Columna Izquierda */}
            <div className="lg:col-span-5 flex flex-col gap-4">
              <div className="rounded-2xl bg-carbon-900/70 border border-carbon-800 p-5 shadow-xl">
                <div className="flex items-center gap-2 text-matrix-400 text-xs font-mono uppercase tracking-wider mb-2">
                  <Cpu className="w-4 h-4" />
                  Diagnóstico de Hardware & Tarea SOC
                </div>
                <h2 className="text-lg font-semibold text-white mb-2">
                  ¿Qué equipo tenés y qué querés vigilar?
                </h2>
                <p className="text-xs text-carbon-400 mb-4 leading-relaxed">
                  Describí tu servidor, VRAM disponible (o si usás NVIDIA NIM en la nube) y el tipo de
                  monitoreo. El enrutador te recomendará la combinación óptima para no desperdiciar recursos.
                </p>

                <div className="mb-3">
                  <span className="text-[11px] text-carbon-400 block mb-2">Escenarios rápidos de prueba:</span>
                  <div className="flex flex-wrap gap-1.5">
                    {QUICK_SCENARIOS.map((sc, idx) => (
                      <button
                        key={idx}
                        disabled={isAnalyzing}
                        onClick={() => {
                          setScenarioInput(sc.prompt);
                          void generarRecomendacion(sc.prompt);
                        }}
                        className="text-[11px] px-2.5 py-1.5 rounded-lg bg-carbon-800/90 hover:bg-carbon-800 text-carbon-300 border border-carbon-700/80 transition-colors text-left cursor-pointer"
                      >
                        {sc.label}
                      </button>
                    ))}
                  </div>
                </div>

                <textarea
                  rows={5}
                  value={scenarioInput}
                  onChange={(e) => setScenarioInput(e.target.value)}
                  placeholder="Ej: Tengo un servidor Linux con 16GB RAM y quiero monitorear logs SSH durante la noche..."
                  className="w-full rounded-xl bg-carbon-950 border border-carbon-800 focus:border-matrix-500 focus:ring-1 focus:ring-matrix-500 p-3.5 text-sm text-carbon-100 placeholder-carbon-500 outline-none resize-none leading-relaxed"
                />

                <button
                  onClick={() => void generarRecomendacion(scenarioInput)}
                  disabled={isAnalyzing || !scenarioInput.trim()}
                  className="mt-4 w-full py-3 px-4 rounded-xl bg-gradient-to-r from-matrix-500 to-emerald-500 hover:from-matrix-400 hover:to-emerald-400 text-carbon-950 font-semibold text-sm flex items-center justify-center gap-2 shadow-lg shadow-matrix-500/20 transition-all cursor-pointer disabled:opacity-60"
                >
                  {isAnalyzing ? (
                    <>
                      <RefreshCw className="w-4 h-4 animate-spin" />
                      Evaluando VRAM, latencia y perfil SOC...
                    </>
                  ) : (
                    <>
                      <Sparkles className="w-4 h-4" />
                      Analizar Escenario y Recomendar
                    </>
                  )}
                </button>
                {advisorError && <p role="alert" className="mt-3 text-sm text-red-300">{advisorError}</p>}
              </div>

              <div className="rounded-2xl bg-carbon-900/40 border border-carbon-800/80 p-4 text-xs text-carbon-400 space-y-2">
                <div className="font-semibold text-carbon-200 flex items-center gap-2">
                  <Activity className="w-4 h-4 text-emerald-400" />
                  ¿Por qué usar un Router en Cascada?
                </div>
                <p className="leading-relaxed">
                  Un modelo grande (70B) analizando logs cada segundo satura tu GPU o consume tu cuota en
                  horas. <span className="text-matrix-300">CyberRouter AI</span> pone un modelo pequeño (8B) de
                  guardia permanente y solo despierta al modelo complejo cuando aparece una intrusión real.
                </p>
              </div>
            </div>

            {/* Columna Derecha */}
            <div className="lg:col-span-7">
              {recommendation && (
                <div className="rounded-2xl bg-carbon-900/80 border border-carbon-800 p-5 sm:p-6 shadow-2xl space-y-5">
                  <div className="flex flex-wrap items-start justify-between gap-3 border-b border-carbon-800 pb-4">
                    <div>
                      <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-[11px] font-mono bg-emerald-500/10 text-emerald-300 border border-emerald-500/30 mb-2">
                        <CheckCircle2 className="w-3.5 h-3.5" />
                        {recommendation.architecturePattern}
                      </span>
                      <h3 className="text-xl font-bold text-white">{recommendation.title}</h3>
                    </div>
                    <div className="px-3 py-1.5 rounded-lg bg-carbon-950 border border-carbon-800 text-xs font-mono text-matrix-300">
                      {recommendation.estimatedCostSavings}
                    </div>
                  </div>

                  {/* Tarjetas Duales */}
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                    <div className="rounded-xl bg-carbon-950/90 border border-matrix-500/40 p-4 relative overflow-hidden">
                      <div className="text-[11px] font-mono uppercase text-matrix-400 mb-1 flex items-center justify-between">
                        <span>1. Sensor Continuo (24/7)</span>
                        <span className="px-2 py-0.5 rounded bg-matrix-500/10 text-matrix-300">{recommendation.primaryModel.params}</span>
                      </div>
                      <div className="text-base font-bold text-white mb-1">{recommendation.primaryModel.name}</div>
                      <div className="text-[11px] font-mono text-carbon-400 mb-3">{recommendation.primaryModel.nimId}</div>
                      <div className="space-y-1.5 text-xs text-carbon-300">
                        <div className="flex items-center gap-2">
                          <HardDrive className="w-3.5 h-3.5 text-matrix-400 shrink-0" />
                          <span>{recommendation.primaryModel.vramLocal}</span>
                        </div>
                        <div className="flex items-center gap-2">
                          <Gauge className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
                          <span>Latencia: {recommendation.primaryModel.latency}</span>
                        </div>
                      </div>
                    </div>

                    <div className="rounded-xl bg-carbon-950/90 border border-matrix-500/40 p-4 relative overflow-hidden">
                      <div className="text-[11px] font-mono uppercase text-matrix-400 mb-1 flex items-center justify-between">
                        <span>2. Escalamiento (Solo Alerta)</span>
                        <span className="px-2 py-0.5 rounded bg-matrix-500/10 text-matrix-300">{recommendation.escalationModel.params}</span>
                      </div>
                      <div className="text-base font-bold text-white mb-1">{recommendation.escalationModel.name}</div>
                      <div className="text-[11px] font-mono text-carbon-400 mb-3">{recommendation.escalationModel.nimId}</div>
                      <div className="space-y-1.5 text-xs text-carbon-300">
                        <div className="flex items-center gap-2">
                          <Server className="w-3.5 h-3.5 text-matrix-400 shrink-0" />
                          <span>{recommendation.escalationModel.nimMode}</span>
                        </div>
                        <div className="flex items-center gap-2">
                          <Shield className="w-3.5 h-3.5 text-amber-400 shrink-0" />
                          <span>{recommendation.escalationModel.socRole}</span>
                        </div>
                      </div>
                    </div>
                  </div>

                  {/* Justificación */}
                  <div className="rounded-xl bg-carbon-950/60 border border-carbon-800/90 p-4">
                    <h4 className="text-xs font-mono uppercase tracking-wider text-carbon-300 mb-3">
                      Justificación Técnica de Ingeniería SOC
                    </h4>
                    <ul className="space-y-2.5 text-sm text-carbon-300">
                      {recommendation.reasoning.map((item, i) => (
                        <li key={i} className="flex items-start gap-2.5 leading-relaxed">
                          <ChevronRight className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
                          <span>{item}</span>
                        </li>
                      ))}
                    </ul>
                  </div>

                  {/* Acciones */}
                  <div className="flex flex-col sm:flex-row items-stretch sm:items-center gap-3 pt-1">
                    <button
                      onClick={() => setActiveTab('terminal')}
                      className="flex-1 py-3 px-4 rounded-xl bg-emerald-500 hover:bg-emerald-400 text-carbon-950 font-semibold text-sm flex items-center justify-center gap-2 shadow-lg shadow-emerald-500/20 transition-all cursor-pointer"
                    >
                      <TerminalIcon className="w-4 h-4" />
                      Cargar en Terminal y Generar Script
                      <ArrowRight className="w-4 h-4" />
                    </button>

                    <button
                      onClick={() => setActiveTab('catalog')}
                      className="py-3 px-4 rounded-xl bg-carbon-800 hover:bg-carbon-700 text-carbon-200 font-medium text-sm flex items-center justify-center gap-2 border border-carbon-700 transition-colors cursor-pointer"
                    >
                      <Layers className="w-4 h-4" />
                      Comparar Todos los Modelos
                    </button>
                  </div>
                </div>
              )}
            </div>
          </div>
        )}

        {activeTab === 'catalog' && (
          <div className="space-y-6">
            {catalogError && <p role="alert" className="text-sm text-red-300">{catalogError}</p>}
            <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 bg-carbon-900/60 border border-carbon-800 rounded-2xl p-4 sm:p-5">
              <div>
                <h2 className="text-lg font-bold text-white">
                  Catálogo de Modelos de Ciberseguridad (NVIDIA NIM y Local)
                </h2>
                <p className="text-xs text-carbon-400 mt-1">
                  Ordenados de menor a mayor complejidad. Hacé clic en "Cómo levantar / Integrar" para obtener el código listo para tu proyecto.
                </p>
              </div>

              <div className="flex flex-wrap gap-2">
                {[
                  { id: 'all', label: `Todos (${models.length})` },
                  { id: 'ultra-light', label: 'Ultra-Livianos (3B - 8B)' },
                  { id: 'intermediate', label: 'Intermedios / Código (12B - 32B)' },
                  { id: 'complex', label: 'Complejos (70B+)' },
                ].map((f) => (
                  <button
                    key={f.id}
                    onClick={() => setTierFilter(f.id as any)}
                    className={`px-3 py-2 rounded-xl text-xs font-medium border transition-all cursor-pointer ${
                      tierFilter === f.id
                        ? 'bg-matrix-500/15 border-matrix-400 text-matrix-300'
                        : 'bg-carbon-950 border-carbon-800 text-carbon-400 hover:text-carbon-200'
                    }`}
                  >
                    {f.label}
                  </button>
                ))}
              </div>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-5">
              {filteredModels.map((model) => {
                const badgeColor =
                  model.tier === 'ultra-light'
                    ? 'bg-emerald-500/10 text-emerald-300 border-emerald-500/30'
                    : model.tier === 'intermediate'
                    ? 'bg-matrix-500/10 text-matrix-300 border-matrix-500/30'
                    : 'bg-matrix-500/10 text-matrix-300 border-matrix-500/30';

                return (
                  <div
                    key={model.id}
                    className="rounded-2xl bg-carbon-900/75 border border-carbon-800 hover:border-carbon-700 p-5 flex flex-col justify-between transition-all shadow-lg"
                  >
                    <div>
                      <div className="flex items-center justify-between gap-2 mb-3">
                        <span className={`px-2.5 py-0.5 rounded-full text-[11px] font-mono border ${badgeColor}`}>
                          {model.tierLabel}
                        </span>
                        <span className="text-xs font-mono font-bold px-2 py-0.5 rounded bg-carbon-950 text-carbon-300 border border-carbon-800">
                          {model.params}
                        </span>
                      </div>

                      <h3 className="text-lg font-bold text-white">{model.name}</h3>
                      <div className="text-[11px] font-mono text-matrix-400/90 mb-3 truncate">{model.nimId}</div>

                      <div className="px-3 py-2 rounded-lg bg-carbon-950/90 border border-carbon-800/90 text-xs font-medium text-emerald-300 mb-3">
                        Rol SOC: {model.socRole}
                      </div>

                      <p className="text-xs text-carbon-300 leading-relaxed mb-4">{model.description}</p>

                      <div className="space-y-2 text-xs text-carbon-400 border-t border-carbon-800/80 pt-3 mb-4">
                        <div className="flex justify-between gap-2">
                          <span className="text-carbon-500">Hardware Local:</span>
                          <span className="text-carbon-200 text-right">{model.vramLocal}</span>
                        </div>
                        <div className="flex justify-between gap-2">
                          <span className="text-carbon-500">Modo NIM:</span>
                          <span className="text-carbon-200 text-right">{model.nimMode}</span>
                        </div>
                        <div className="flex justify-between gap-2">
                          <span className="text-carbon-500">Latencia Est.:</span>
                          <span className="text-matrix-300 font-mono">{model.latency}</span>
                        </div>
                      </div>
                    </div>


                  </div>
                );
              })}
            </div>
          </div>
        )}

        {activeTab === 'terminal' && (
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
            {/* Terminal */}
            <div className="lg:col-span-7 min-w-0 flex flex-col rounded-2xl bg-carbon-950 border border-carbon-800 overflow-hidden shadow-2xl min-h-[420px] sm:min-h-[520px]">
              <div className="px-4 py-3 bg-carbon-900 border-b border-carbon-800 flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <span className="w-3 h-3 rounded-full bg-rose-500/80"></span>
                  <span className="w-3 h-3 rounded-full bg-amber-500/80"></span>
                  <span className="w-3 h-3 rounded-full bg-emerald-500/80"></span>
                  <span className="ml-2 text-xs font-mono text-carbon-300">
                    cyberrouter@soc-sentinel:~ (zsh / nim-proxy)
                  </span>
                </div>

                <button
                  onClick={runNightWatchSimulation}
                  disabled={isSimulatingWatch}
                  className="px-3 py-1 rounded-lg bg-emerald-500/15 hover:bg-emerald-500/25 border border-emerald-500/40 text-emerald-300 text-xs font-mono flex items-center gap-1.5 transition-colors cursor-pointer disabled:opacity-50"
                >
                  <Play className="w-3.5 h-3.5" />
                  {isSimulatingWatch ? 'Vigilando logs...' : 'Simular Guardia Nocturna'}
                </button>
              </div>

              <div className="px-3 py-2 bg-carbon-900/50 border-b border-carbon-800/80 flex flex-wrap items-center gap-1.5">
                <span className="text-[11px] font-mono text-carbon-500 mr-1">Atajos:</span>
                {['status', 'models', 'test-nim', 'deploy-monitor', 'help'].map((cmd) => (
                  <button
                    key={cmd}
                    onClick={() => setTerminalInput(cmd)}
                    className="px-2 py-0.5 rounded bg-carbon-800 hover:bg-carbon-700 text-[11px] font-mono text-matrix-300 border border-carbon-700/70 cursor-pointer"
                  >
                    {cmd}
                  </button>
                ))}
              </div>

              <div className="flex-1 p-4 font-mono text-xs space-y-2.5 overflow-y-auto max-h-[380px]">
                {terminalLines.map((line) => {
                  const colorClass =
                    line.type === 'cmd'
                      ? 'text-white font-semibold'
                      : line.type === 'success'
                      ? 'text-emerald-400'
                      : line.type === 'warn'
                      ? 'text-amber-300'
                      : line.type === 'alert'
                      ? 'text-rose-400 font-semibold'
                      : line.type === 'ai'
                      ? 'text-matrix-300'
                      : 'text-carbon-300';

                  return (
                    <div key={line.id} className="leading-relaxed whitespace-pre-wrap [overflow-wrap:anywhere]">
                      <span className="text-carbon-600 mr-2">[{line.timestamp}]</span>
                      {line.type === 'cmd' && <span className="text-emerald-400 mr-1.5">$</span>}
                      <span className={colorClass}>{line.text}</span>
                    </div>
                  );
                })}
                <div ref={terminalEndRef} />
              </div>

              <form onSubmit={handleTerminalCommand} className="p-3 bg-carbon-900/90 border-t border-carbon-800 flex items-center gap-2">
                <span className="text-emerald-400 font-mono text-xs font-bold">$</span>
                <input
                  type="text"
                  value={terminalInput}
                  onChange={(e) => setTerminalInput(e.target.value)}
                  placeholder='Escribí un comando (ej: "deploy-monitor" o "ask que modelo uso para logs")...'
                  aria-label="Comando de la terminal"
                  className="min-w-0 flex-1 bg-transparent text-base sm:text-xs font-mono text-white placeholder-carbon-500 outline-none"
                />
                <button type="submit" className="px-3 py-1.5 rounded-lg bg-matrix-500 hover:bg-matrix-400 text-carbon-950 font-semibold text-xs transition-colors cursor-pointer">
                  Ejecutar
                </button>
              </form>
            </div>

            {/* Panel Lateral: Scripts */}
            <div className="lg:col-span-5 min-w-0 flex flex-col rounded-2xl bg-carbon-900/75 border border-carbon-800 p-4 sm:p-5 shadow-xl">
              <div className="flex items-center justify-between gap-2 mb-3">
                <div className="flex items-center gap-2">
                  <FileCode2 className="w-4 h-4 text-matrix-400" />
                  <h3 className="text-sm font-bold text-white">Scripts Listos para Producción</h3>
                </div>
              </div>

              <div className="flex flex-wrap gap-1.5 mb-3">
                {['monitor_ssh', 'docker_nim', 'telegram_alert'].map((key) => (
                  <button
                    key={key}
                    onClick={() => setSelectedScriptKey(key)}
                    className={`px-2.5 py-1.5 rounded-lg text-[11px] font-mono border transition-colors cursor-pointer ${
                      selectedScriptKey === key
                        ? 'bg-matrix-500/15 border-matrix-400 text-matrix-300'
                        : 'bg-carbon-950 border-carbon-800 text-carbon-400 hover:text-carbon-200'
                    }`}
                  >
                    {key}
                  </button>
                ))}
              </div>

              <div className="mb-3">
                <div className="text-xs font-semibold text-carbon-200">
                  {selectedScriptKey === 'monitor_ssh' && 'monitor_nocturno_ssh.py'}
                  {selectedScriptKey === 'docker_nim' && 'docker-compose-nim.yml'}
                  {selectedScriptKey === 'telegram_alert' && 'regla_alerta_telegram.py'}
                </div>
                <p className="text-[11px] text-carbon-400 mt-0.5 leading-relaxed">
                  {selectedScriptKey === 'monitor_ssh' && 'Vigila /var/log/auth.log en tiempo real usando Llama 3.1 8B para triaje rápido y escala automáticamente a Llama 3.3 70B si detecta intrusión.'}
                  {selectedScriptKey === 'docker_nim' && 'Levanta CyberRouter AI en tu servidor Linux (16GB RAM / RTX 3060) conectando modelos locales con la nube de NVIDIA NIM.'}
                  {selectedScriptKey === 'telegram_alert' && 'Envía un resumen ejecutivo generado por IA a tu teléfono solo cuando ocurre un evento crítico durante la madrugada.'}
                </p>
              </div>

              <div className="relative flex-1 rounded-xl bg-carbon-950 border border-carbon-800 overflow-hidden flex flex-col">
                <div className="px-3 py-2 bg-carbon-900/90 border-b border-carbon-800 flex items-center justify-between">
                  <span className="text-[11px] font-mono text-carbon-400">{selectedScriptKey}.py</span>
                  <button
                    onClick={() => handleCopy('// script content', selectedScriptKey)}
                    className="flex items-center gap-1.5 px-2.5 py-1 rounded bg-carbon-800 hover:bg-carbon-700 text-xs text-carbon-200 cursor-pointer"
                  >
                    {copiedId === selectedScriptKey ? (
                      <>
                        <Check className="w-3.5 h-3.5 text-emerald-400" />
                        Copiado
                      </>
                    ) : (
                      <>
                        <Copy className="w-3.5 h-3.5" />
                        Copiar
                      </>
                    )}
                  </button>
                </div>

                <pre className="p-3.5 text-[11px] font-mono text-carbon-300 overflow-auto max-h-[300px] leading-relaxed">
                  <code>{selectedScriptKey === 'monitor_ssh' ? '# cyberrouter-daemon monitor nocturno...\n# (código completo en /daemons/monitor_nocturno_ssh.py del backend)' : selectedScriptKey === 'docker_nim' ? '# docker-compose-nim.yml...' : '# telegram alert webhook...'}</code>
                </pre>
              </div>
            </div>
          </div>
        )}
      </main>

      {/* Footer */}
      <footer className="border-t border-carbon-800/90 bg-carbon-950/60 py-4">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 flex flex-col sm:flex-row items-center justify-between gap-2 text-xs text-carbon-500">
          <div className="flex items-center gap-2">
            <Shield className="w-3.5 h-3.5 text-matrix-400" />
            <span>CyberRouter AI — Self-hosted SOC Intelligence Gateway</span>
          </div>
          <div className="font-mono text-[11px] text-center sm:text-right">
            v1.4.0 • NIM Security Gateway • Cascade 8B → 70B • MITRE ATT&CK + CVE/KillChain
          </div>
        </div>
      </footer>
    </div>
  );
}
