import React, { useEffect, useState } from 'react';
import { usePWAInstall } from '../hooks/usePWAInstall';
import { Download, Smartphone, X } from 'lucide-react';

export const PWAInstallButton: React.FC<{ isDark?: boolean }> = ({ isDark = true }) => {
  const { isInstallable, isInstalled, isIOS, install } = usePWAInstall();
  const [showIOSGuide, setShowIOSGuide] = useState(false);
  const [showGenericGuide, setShowGenericGuide] = useState(false);

  useEffect(() => {
    if (!showIOSGuide && !showGenericGuide) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        setShowIOSGuide(false);
        setShowGenericGuide(false);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [showIOSGuide, showGenericGuide]);

  // If already running standalone, suppress
  if (isInstalled) {
    return null;
  }

  const modalCardCls = isDark
    ? 'bg-slate-900 border-slate-800 text-slate-200'
    : 'bg-white border-slate-200 text-slate-800 shadow-xl';
  const modalHeaderBorder = isDark ? 'border-slate-800' : 'border-slate-200';
  const modalBodyText = isDark ? 'text-slate-300' : 'text-slate-600';
  const triggerBtnCls = isDark
    ? 'bg-slate-800/80 hover:bg-slate-800 text-slate-300 border-slate-700'
    : 'bg-slate-100 hover:bg-slate-200 text-slate-700 border-slate-300';

  // Chromium / Android / Desktop flow
  if (isInstallable) {
    return (
      <button
        onClick={install}
        className="flex items-center space-x-1.5 px-3 py-1.5 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-slate-950 font-bold text-xs shadow-md shadow-cyan-500/20 transition-all"
        title="Install CCK as a desktop/mobile app"
      >
        <Download className="w-3.5 h-3.5" />
        <span>Install App</span>
      </button>
    );
  }

  // iOS Safari flow
  if (isIOS) {
    return (
      <>
        <button
          onClick={() => setShowIOSGuide(true)}
          className={`flex items-center space-x-1.5 px-3 py-1.5 rounded-lg text-xs border transition-all ${triggerBtnCls}`}
          title="Install on iPhone/iPad"
        >
          <Smartphone className="w-3.5 h-3.5 text-cyan-500" />
          <span>Add to iOS</span>
        </button>

        {showIOSGuide && (
          <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 backdrop-blur-sm p-4">
            <div className={`w-full max-w-sm rounded-xl border p-6 text-xs space-y-3 animate-fadeIn ${modalCardCls}`}>
              <div className={`flex justify-between items-center border-b pb-2 ${modalHeaderBorder}`}>
                <h3 className="font-bold text-sm">Install on iPhone / iPad</h3>
                <button
                  onClick={() => setShowIOSGuide(false)}
                  aria-label="Close modal"
                  className={isDark ? 'text-slate-400 hover:text-white' : 'text-slate-500 hover:text-slate-900'}
                >
                  <X className="w-4 h-4" />
                </button>
              </div>
              <p className={`leading-relaxed ${modalBodyText}`}>
                1. Tap the <strong>Share</strong> button in the Safari toolbar.
                <br />
                2. Scroll down and tap <strong>Add to Home Screen</strong>.
                <br />
                3. CCK will launch as a standalone application.
              </p>
              <button
                onClick={() => setShowIOSGuide(false)}
                className={`w-full mt-3 py-2 rounded-lg font-medium ${
                  isDark ? 'bg-slate-800 hover:bg-slate-700 text-white' : 'bg-slate-200 hover:bg-slate-300 text-slate-900'
                }`}
              >
                Got it
              </button>
            </div>
          </div>
        )}
      </>
    );
  }

  // Generic fallback: direct in-app guide on installing
  return (
    <>
      <button
        onClick={() => setShowGenericGuide(true)}
        className={`hidden sm:flex items-center space-x-1.5 px-2.5 py-1.5 rounded-lg text-xs border transition-all ${triggerBtnCls}`}
        title="Install CCK app"
      >
        <Download className="w-3.5 h-3.5 text-cyan-500" />
        <span>Install</span>
      </button>

      {showGenericGuide && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 backdrop-blur-sm p-4">
          <div className={`w-full max-w-sm rounded-xl border p-6 text-xs space-y-3 animate-fadeIn ${modalCardCls}`}>
            <div className={`flex justify-between items-center border-b pb-2 ${modalHeaderBorder}`}>
              <h3 className="font-bold text-sm">Install CCK Application</h3>
              <button
                onClick={() => setShowGenericGuide(false)}
                aria-label="Close modal"
                className={isDark ? 'text-slate-400 hover:text-white' : 'text-slate-500 hover:text-slate-900'}
              >
                <X className="w-4 h-4" />
              </button>
            </div>
            <p className={`leading-relaxed ${modalBodyText}`}>
              To install CCK as a standalone desktop or mobile application:
              <br />
              1. Open your browser menu (click <strong>⋮</strong> or the install icon in the address bar).
              <br />
              2. Select <strong>Install CCK</strong> or <strong>Add to Home Screen</strong>.
            </p>
            <button
              onClick={() => setShowGenericGuide(false)}
              className="w-full mt-3 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-slate-950 font-bold transition-colors"
            >
              Understood
            </button>
          </div>
        </div>
      )}
    </>
  );
};
