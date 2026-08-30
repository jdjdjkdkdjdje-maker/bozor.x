import React, { useState, useEffect } from 'react';
import { Smartphone, Download, ShieldCheck, ExternalLink, CheckCircle, Info, Layers, RefreshCw } from 'lucide-react';

export default function PwaInstaller() {
  const [deferredPrompt, setDeferredPrompt] = useState(null);
  const [isInstalled, setIsInstalled] = useState(false);

  useEffect(() => {
    window.addEventListener('beforeinstallprompt', (e) => {
      e.preventDefault();
      setDeferredPrompt(e);
    });

    if (window.matchMedia('(display-mode: standalone)').matches) {
      setIsInstalled(true);
    }
  }, []);

  const handleInstallClick = async () => {
    if (deferredPrompt) {
      deferredPrompt.prompt();
      const { outcome } = await deferredPrompt.userChoice;
      if (outcome === 'accepted') {
        setIsInstalled(true);
      }
      setDeferredPrompt(null);
    } else {
      alert("Ilova PWA standartida tayyorlangan. Android Chrome yoki Brave brauzerida 'Ekran-ga qo'shish' (Add to Home Screen) tugmasini bosing.");
    }
  };

  return (
    <div className="max-w-4xl mx-auto space-y-6">
      <div className="bg-[#121824] p-6 rounded-2xl border border-slate-800 space-y-6">
        <div className="flex items-center gap-4">
          <div className="w-14 h-14 rounded-2xl bg-gradient-to-br from-emerald-500 to-teal-700 flex items-center justify-center text-slate-950 shadow-lg shadow-emerald-500/20 shrink-0">
            <Smartphone className="w-8 h-8 stroke-[2.5]" />
          </div>
          <div>
            <h2 className="text-lg font-bold text-slate-100 flex items-center gap-2">
              Mobil APK va PWA Ilova Yuklab Olish
            </h2>
            <p className="text-xs text-slate-400 mt-0.5">
              Android va iOS qurilmalaringizga bir bosish bilan doimiy ilova sifatida o'rnating.
            </p>
          </div>
        </div>

        {/* Action Button */}
        <div className="p-5 bg-slate-950 rounded-xl border border-slate-800 flex flex-col sm:flex-row items-center justify-between gap-4">
          <div>
            <div className="text-sm font-bold text-emerald-400 flex items-center gap-2">
              <ShieldCheck className="w-4 h-4" />
              Progressive Web App (PWA / APK) Tayyor
            </div>
            <p className="text-xs text-slate-400 mt-1">
              {isInstalled
                ? "Dastur qurilmangizga o'rnatilgan!"
                : "Android telefoningizga APK kabi to'g'ridan-to'g mehnatsiz o'rnatishingiz mumkin."}
            </p>
          </div>

          <button
            onClick={handleInstallClick}
            className="w-full sm:w-auto px-6 py-3 rounded-xl bg-gradient-to-r from-emerald-500 to-teal-500 hover:from-emerald-400 hover:to-teal-400 text-slate-950 font-bold text-xs transition-all flex items-center justify-center gap-2 shadow-lg shadow-emerald-500/20 shrink-0"
          >
            <Download className="w-4 h-4" />
            <span>{isInstalled ? "Ilova O'rnatilgan" : "Ilovani O'rnatis / APK"}</span>
          </button>
        </div>

        {/* Android / iOS Installation Instructions */}
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4 pt-2">
          {/* Android instructions */}
          <div className="p-4 bg-slate-900 rounded-xl border border-slate-800 space-y-3">
            <h3 className="text-xs font-bold text-emerald-400 flex items-center gap-2">
              <Layers className="w-4 h-4" />
              Android (Chrome / Brave)
            </h3>
            <ol className="text-xs text-slate-300 space-y-2 list-decimal list-inside">
              <li>Ushbu dasturni Chrome brauzerida oching.</li>
              <li>O'ng yuqoridagi <strong>3 nuqta (Menu)</strong> tugmasini bosing.</li>
              <li><strong>"Ilovani o'rnatish" (Install App)</strong> yoki <strong>"Bosh ekranga qo'shish"</strong> tugmasini tanlang.</li>
              <li>Dastur telefoningiz menyusida APK ilova kabi paydo bo'ladi.</li>
            </ol>
          </div>

          {/* APK Converter */}
          <div className="p-4 bg-slate-900 rounded-xl border border-slate-800 space-y-3">
            <h3 className="text-xs font-bold text-cyan-400 flex items-center gap-2">
              <ExternalLink className="w-4 h-4" />
              Standart APK Paket Yaratish (PWABuilder)
            </h3>
            <p className="text-xs text-slate-300 leading-relaxed">
              Agarda sizga Google Play yoki fayl ko'rinishida imzoli <strong>.apk / .aab</strong> kerak bo'lsa:
            </p>
            <ul className="text-xs text-slate-400 space-y-1.5 list-disc list-inside">
              <li>Ushbu domen URL manzilidan nusxa oling.</li>
              <li><strong>PWABuilder.com</strong> saytiga o'ting.</li>
              <li>URL manzilni kiritib, 1-sekundda <strong>Android APK Paketini</strong> yuklab oling.</li>
            </ul>
          </div>
        </div>
      </div>
    </div>
  );
}
