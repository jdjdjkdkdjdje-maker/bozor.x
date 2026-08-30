import React, { useState } from 'react';
import { KeyRound, Hash, Lock, CheckCircle2, AlertTriangle, ShieldCheck, Copy, Check } from 'lucide-react';

export default function SecurityTools() {
  // Password state
  const [password, setPassword] = useState('');
  const [passResult, setPassResult] = useState(null);

  // Hash state
  const [text, setText] = useState('');
  const [hashResult, setHashResult] = useState(null);
  const [copiedKey, setCopiedKey] = useState(null);

  const handlePasswordCheck = async (val) => {
    setPassword(val);
    if (!val) {
      setPassResult(null);
      return;
    }

    try {
      const res = await fetch('/api/crypto/password-check', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ password: val })
      });
      const data = await res.json();
      setPassResult(data);
    } catch (err) {
      console.error(err);
    }
  };

  const handleHashGenerate = async (e) => {
    e.preventDefault();
    if (!text) return;

    try {
      const res = await fetch('/api/crypto/hash', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ text })
      });
      const data = await res.json();
      setHashResult(data);
    } catch (err) {
      console.error(err);
    }
  };

  const copyToClipboard = (key, val) => {
    navigator.clipboard.writeText(val);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(null), 2000);
  };

  return (
    <div className="max-w-5xl mx-auto grid grid-cols-1 md:grid-cols-2 gap-6">
      {/* Password Strength Analyzer */}
      <div className="bg-[#121824] p-6 rounded-2xl border border-slate-800 space-y-5">
        <div>
          <h2 className="text-base font-bold text-slate-100 flex items-center gap-2">
            <KeyRound className="w-5 h-5 text-emerald-400" />
            Parol Kuchini Baholash
          </h2>
          <p className="text-xs text-slate-400 mt-1">
            Parolning entropiyasi va xakerlar Brute-Force hujumlariga qarshi chidamliligini tekshiring.
          </p>
        </div>

        <div className="space-y-3">
          <label className="text-xs font-semibold text-slate-300">Tekshirish uchun parol kiring:</label>
          <input
            type="text"
            value={password}
            onChange={(e) => handlePasswordCheck(e.target.value)}
            placeholder="Parol kiritib ko'ring..."
            className="w-full bg-slate-950 border border-slate-800 rounded-xl px-4 py-3 text-sm text-slate-100 placeholder-slate-500 focus:outline-none focus:border-emerald-500"
          />
        </div>

        {passResult && (
          <div className="p-4 bg-slate-950 rounded-xl border border-slate-800 space-y-3">
            <div className="flex items-center justify-between">
              <span className="text-xs text-slate-400">Parol Holati:</span>
              <span
                className={`text-xs font-bold px-2.5 py-1 rounded-full ${
                  passResult.score >= 80
                    ? 'bg-emerald-500/20 text-emerald-400 border border-emerald-500/30'
                    : passResult.score >= 50
                    ? 'bg-amber-500/20 text-amber-400 border border-amber-500/30'
                    : 'bg-red-500/20 text-red-400 border border-red-500/30'
                }`}
              >
                {passResult.status} ({passResult.score}/100)
              </span>
            </div>

            {/* Progress bar */}
            <div className="w-full bg-slate-800 rounded-full h-2">
              <div
                className={`h-2 rounded-full transition-all duration-300 ${
                  passResult.score >= 80 ? 'bg-emerald-400' : passResult.score >= 50 ? 'bg-amber-400' : 'bg-red-400'
                }`}
                style={{ width: `${passResult.score}%` }}
              ></div>
            </div>

            {passResult.feedback.length > 0 && (
              <div className="space-y-1.5 pt-2">
                <span className="text-[11px] font-semibold text-slate-400">Tavsiyalar:</span>
                {passResult.feedback.map((item, idx) => (
                  <div key={idx} className="flex items-center gap-2 text-xs text-amber-300">
                    <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
                    <span>{item}</span>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}
      </div>

      {/* Cryptographic Hash Generator */}
      <div className="bg-[#121824] p-6 rounded-2xl border border-slate-800 space-y-5">
        <div>
          <h2 className="text-base font-bold text-slate-100 flex items-center gap-2">
            <Hash className="w-5 h-5 text-emerald-400" />
            Kriptografik Hash Generator
          </h2>
          <p className="text-xs text-slate-400 mt-1">
            Ixtiyoriy matn uchun MD5, SHA-1, SHA-256 va Base64 qiymatlarini yarating.
          </p>
        </div>

        <form onSubmit={handleHashGenerate} className="space-y-3">
          <label className="text-xs font-semibold text-slate-300">Matn yoki Parol:</label>
          <div className="flex gap-2">
            <input
              type="text"
              value={text}
              onChange={(e) => setText(e.target.value)}
              placeholder="Matn kiriting..."
              className="flex-1 bg-slate-950 border border-slate-800 rounded-xl px-4 py-3 text-sm text-slate-100 placeholder-slate-500 focus:outline-none focus:border-emerald-500"
            />
            <button
              type="submit"
              className="px-5 py-3 rounded-xl bg-emerald-500 hover:bg-emerald-400 text-slate-950 font-bold transition-all"
            >
              Hashlash
            </button>
          </div>
        </form>

        {hashResult && (
          <div className="space-y-2.5 pt-2">
            {Object.entries(hashResult.hashes).map(([alg, val]) => (
              <div key={alg} className="p-3 bg-slate-950 rounded-xl border border-slate-800/80 space-y-1">
                <div className="flex items-center justify-between text-[11px]">
                  <span className="font-bold text-emerald-400 uppercase">{alg}</span>
                  <button
                    onClick={() => copyToClipboard(alg, val)}
                    className="text-slate-400 hover:text-emerald-400 flex items-center gap-1 transition-colors"
                  >
                    {copiedKey === alg ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                    <span>{copiedKey === alg ? "Nusxalandi" : "Nusxalash"}</span>
                  </button>
                </div>
                <div className="text-xs font-mono text-slate-300 break-all bg-slate-900 p-2 rounded">
                  {val}
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
