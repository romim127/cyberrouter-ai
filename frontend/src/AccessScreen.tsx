import { useState, type FormEvent } from 'react';
import { ArrowRight } from 'lucide-react';
import shield from './assets/infinity-shield.svg';

type AccessScreenProps = {
  endpoint: string;
  checkGateway: (signal: AbortSignal) => Promise<{ status: string }>;
  onEnter: () => void;
};

export default function AccessScreen({ endpoint, checkGateway, onEnter }: AccessScreenProps) {
  const [checking, setChecking] = useState(false);
  const [error, setError] = useState('');

  async function enter(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (checking) return;
    setChecking(true);
    setError('');
    const controller = new AbortController();
    const timeout = window.setTimeout(() => controller.abort(), 8000);
    try {
      const health = await checkGateway(controller.signal);
      if (health.status !== 'healthy') throw new Error('Gateway unavailable');
    } catch {
      setError('No pudimos conectar con el gateway. Comprobá que CyberRouter AI esté en ejecución y probá de nuevo.');
      return;
    } finally {
      window.clearTimeout(timeout);
      setChecking(false);
    }
    onEnter();
  }

  return (
    <main className="grid min-h-dvh place-items-center bg-carbon-950 bg-[radial-gradient(ellipse_at_31%_44%,#132a1c,transparent_48%)] px-4 py-8 sm:px-7">
      <section aria-labelledby="access-title" className="grid w-full max-w-[920px] overflow-hidden rounded-3xl border border-carbon-800 bg-[#141616] md:grid-cols-[0.88fr_1.35fr]">
        <div className="grid min-h-[190px] place-items-center border-b border-carbon-800 bg-[radial-gradient(ellipse_at_center,#15291b,#101611_57%,#0b0c0c_82%)] md:min-h-[436px] md:border-b-0 md:border-r">
          <img src={shield} alt="Infinity NextGenAI" className="w-[135px] md:w-[222px]" />
        </div>
        <div className="px-6 py-8 md:px-[42px] md:pb-[41px] md:pt-[47px]">
          <p className="mb-2 text-[15px] font-semibold text-carbon-400">NextGenAI Labs</p>
          <h1 id="access-title" className="mb-[19px] text-[clamp(2rem,5vw,3.4375rem)] font-extrabold leading-[1.05] tracking-[-0.06em]">CyberRouter AI</h1>
          <h2 className="mb-1 text-xl font-semibold tracking-tight">Tu centro de operaciones SOC</h2>
          <p className="mb-[26px] text-[15px] text-carbon-400">Revisá alertas, consultá eventos y analizá incidentes.</p>
          <form onSubmit={enter} aria-busy={checking}>
            <label htmlFor="gateway-endpoint" className="mb-2 block text-sm font-semibold">Endpoint del gateway</label>
            <input id="gateway-endpoint" readOnly value={endpoint} className="min-w-0 w-full rounded-lg border border-carbon-700 bg-[#0e1010] px-3.5 py-3 font-mono text-sm text-carbon-100" />
            <button type="submit" disabled={checking} className="mt-3 flex w-full items-center justify-between gap-3 rounded-lg bg-matrix-500 px-4 py-3 text-left text-sm font-bold text-carbon-950 hover:bg-matrix-400 focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-4 focus-visible:outline-matrix-300 disabled:opacity-60">
              {checking ? 'Conectando con el gateway…' : 'Acceder a CyberRouter AI'}
              <ArrowRight aria-hidden="true" className="h-4 w-4 shrink-0" />
            </button>
            {error && <p role="alert" className="mt-3 text-sm text-amber-300">{error}</p>}
          </form>
        </div>
      </section>
    </main>
  );
}
