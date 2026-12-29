import { useState } from 'react';
import { Gamepad2, HelpCircle, Laptop, Monitor, Smartphone, X } from 'lucide-react';
import { GUIDE_BEN_DEVICES, GuideDeviceId } from '../game/gameData';

interface GuideBenModalProps {
  controllerConnected?: boolean;
  touchControlsOn?: boolean;
  onClose: () => void;
}

const DEVICE_ORDER: ReadonlyArray<{ id: GuideDeviceId; short: string }> = [
  { id: 'pc', short: 'PC' },
  { id: 'laptop', short: 'Laptop' },
  { id: 'controller', short: 'Controller' },
  { id: 'mobile', short: 'Mobile' },
];

export function GuideBenModal({
  controllerConnected = false,
  touchControlsOn = false,
  onClose,
}: GuideBenModalProps) {
  const [device, setDevice] = useState<GuideDeviceId>(() =>
    controllerConnected ? 'controller' : touchControlsOn ? 'mobile' : 'pc'
  );
  const info = GUIDE_BEN_DEVICES[device];

  const renderIcon = (id: GuideDeviceId) => {
    if (id === 'pc') return <Monitor className="w-4 h-4" />;
    if (id === 'laptop') return <Laptop className="w-4 h-4" />;
    if (id === 'controller') return <Gamepad2 className="w-4 h-4" />;
    return <Smartphone className="w-4 h-4" />;
  };

  return (
    <div
      className="fixed inset-0 z-40 flex items-center justify-center bg-slate-950/70 p-3 sm:p-4"
      role="dialog"
      aria-modal="true"
      aria-label="Guide Ben Controls & Tips"
      data-testid="guide-ben-modal"
    >
      <div className="w-full max-w-3xl max-h-[90vh] flex flex-col rounded-2xl bg-slate-950/96 border border-sky-400/40 p-4 sm:p-6 text-white shadow-2xl overflow-hidden">
        <div className="flex items-start justify-between gap-3 pb-3 border-b border-white/10">
          <div className="flex items-center gap-3">
            <div className="w-10 h-10 rounded-xl bg-sky-500/20 border border-sky-400/50 flex items-center justify-center text-sky-300 shrink-0">
              <HelpCircle className="w-5 h-5" />
            </div>
            <div>
              <h2 className="font-display text-2xl font-bold tracking-wide text-sky-200 leading-tight">
                Guide Ben · Device Field Manual
              </h2>
              <p className="text-xs text-slate-300">
                Select your device for exact controls, Double Jump (3.5s CD), Stronghold Slide Gates, and pro bot tactics.
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="p-2 rounded-lg hover:bg-white/10 text-slate-300 hover:text-white cursor-pointer"
            aria-label="Close Guide Ben"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Device Tabs */}
        <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 mt-3">
          {DEVICE_ORDER.map((item) => {
            const active = device === item.id;
            return (
              <button
                key={item.id}
                type="button"
                data-testid={`guide-tab-${item.id}`}
                onClick={() => setDevice(item.id)}
                className={`flex items-center justify-center gap-2 px-3 py-2 rounded-xl border text-xs sm:text-sm font-bold transition-colors cursor-pointer ${
                  active
                    ? 'bg-sky-500 text-slate-950 border-sky-300'
                    : 'bg-slate-900 text-slate-200 border-white/10 hover:bg-slate-800'
                }`}
              >
                {renderIcon(item.id)}
                <span>{item.short}</span>
              </button>
            );
          })}
        </div>

        <div className="locker-scroll overflow-y-auto flex-1 min-h-0 mt-4 pr-1 space-y-4">
          <div className="rounded-xl bg-slate-900/90 border border-white/10 p-3.5">
            <div className="font-display text-lg font-bold text-white">{info.label}</div>
            <p className="text-xs sm:text-sm text-slate-300 mt-0.5">{info.summary}</p>
          </div>

          {/* Bindings Table */}
          <div className="rounded-xl bg-slate-900/80 border border-white/10 overflow-hidden">
            <div className="px-4 py-2 bg-slate-900 border-b border-white/10 text-[11px] font-bold uppercase tracking-wider text-sky-300">
              Controls & Keybinds
            </div>
            <div className="divide-y divide-white/10">
              {info.controls.map((row) => (
                <div
                  key={row.action}
                  className="flex flex-wrap items-center justify-between gap-2 px-4 py-2.5 text-xs sm:text-sm"
                >
                  <span className="text-slate-200 font-medium">{row.action}</span>
                  <span className="px-2.5 py-1 rounded-md bg-slate-950 border border-sky-400/30 font-mono-num text-amber-300 font-semibold text-xs">
                    {row.input}
                  </span>
                </div>
              ))}
            </div>
          </div>

          {/* Strategy Tips */}
          <div className="rounded-xl bg-amber-950/25 border border-amber-400/30 p-3.5 space-y-1.5">
            <div className="text-xs font-bold uppercase tracking-wider text-amber-300">
              Ben&apos;s Arena Tips
            </div>
            <ul className="space-y-1 text-xs sm:text-sm text-slate-200 list-disc list-inside">
              {info.tips.map((tip) => (
                <li key={tip}>{tip}</li>
              ))}
            </ul>
          </div>
        </div>

        <div className="pt-3 mt-3 border-t border-white/10 flex justify-end">
          <button
            type="button"
            onClick={onClose}
            className="px-5 py-2 rounded-lg bg-sky-500 hover:bg-sky-400 text-slate-950 text-sm font-bold cursor-pointer transition-colors"
          >
            Got It
          </button>
        </div>
      </div>
    </div>
  );
}
