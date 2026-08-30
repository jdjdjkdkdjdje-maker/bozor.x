import React, { useState } from 'react';
import { ShieldAlert, Search, AlertCircle, CheckCircle2, Shield, Globe, Server, Terminal, Lock } from 'lucide-react';

export default function Scanner() {
  const [url, setUrl] = useState('');
  const [loading, setLoading] = useState(false);
  const [results, setResults] = useState(null);
  const [activeSubTab, setActiveSubTab] = useState('web');

  // Port scanner state
  const [host, setHost] = useState('');
  const [portLoading, setPortLoading] = useState(false);
  const [portResults, setPortResults] = useState(null);

  const handleWebScan = async (e) => {
    e.preventDefault();
    if (!url.trim()) return;

    setLoading(true);
    try {
      const res = await fetch('/api/scan/url', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url })
      });
      const data = await res.json();
      setResults(data);
    } catch (err) {
      console.error(err);
    } finally {
      setLoading(false);
    }
  };

  const handlePortScan = async (e) => {
    e.preventDefault();
    if (!host.trim()) return;

    setPortLoading(true);
    try {
      const res = await fetch('/api/scan/port-scan', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ host })
      });
      const data = await res.json();
      setPortResults(data);
    } catch (err) {
      console.error(err);
    } finally {
      setPortLoading(false);
    }
  };

  return (
    <div className="max-w-5xl mx-auto space-y-6">
      {/* Sub-tab Navigation */}
      <div className="flex items-center gap-2 border-b border-slate-800 pb-3">
        <button
          onClick={() => setActiveSubTab('web')}
          className={`flex items-center gap-2 px-4 py-2 rounded-xl text-xs font-semibold transition-all ${
            activeSubTab === 'web'
              ? 'bg-emerald-500 text-slate-950 shadow-lg shadow-emerald-500/20'
              : 'bg-slate-900 text-slate-400 hover:text-slate-200'
          }`}
        >
          <Globe className="w-4 h-4" />
          <span>Web Vulnerability Inspector</span>
        </button>

        <button
          onClick={() => setActiveSubTab('port')}
          className={`flex items-center gap-2 px-4 py-2 rounded-xl text-xs font-semibold transition-all ${
            activeSubTab === 'port'
              ? 'bg-emerald-500 text-slate-950 shadow-lg shadow-emerald-500/20'
              : 'bg-slate-900 text-slate-400 hover:text-slate-200'
          }`}
        >
          <Server className="w-4 h-4" />
          <span>Port & Network Auditor</span>
        </button>
      </div>

      {activeSubTab === 'web' && (
        <div className="bg-[#121824] p-6 rounded-2xl border border-slate-800 space-y-6">
          <div>
            <h2 className="text-base font-bold text-slate-100 flex items-center gap-2">
              <ShieldAlert className="w-5 h-5 text-emerald-400" />
              Web Ilova Xavfsizlik Skaneri (OWASP Audit)
            </h2>
            <p className="text-xs text-slate-400 mt-1">
              Veb-sayt xavfsizlik sarlavhalari, SSL/TLS sertifikati va asosiy OWASP zaifliklarini audit qilish simulyatsiyasi.
            </p>
          </div>

          <form onSubmit={handleWebScan} className="flex flex-col sm:flex-row gap-3">
            <input
              type="text"
              value={url}
              onChange={(e) => setUrl(e.target.value)}
              placeholder="Veb-sayt domeni yoki URL kiriting (masalan: example.com)"
              className="flex-1 bg-slate-950 border border-slate-800 rounded-xl px-4 py-3 text-sm text-slate-100 placeholder-slate-500 focus:outline-none focus:border-emerald-500"
            />
            <button
              type="submit"
              disabled={loading}
              className="px-6 py-3 rounded-xl bg-emerald-500 hover:bg-emerald-400 text-slate-950 font-bold transition-all flex items-center justify-center gap-2"
            >
              {loading ? <Search className="w-4 h-4 animate-spin" /> : <Search className="w-4 h-4" />}
              <span>Audit Qilish</span>
            </button>
          </form>

          {results && (
            <div className="space-y-4 pt-4 border-t border-slate-800">
              <div className="flex items-center justify-between p-4 bg-slate-900 rounded-xl border border-slate-800">
                <div>
                  <span className="text-xs text-slate-400">Nishon URL:</span>
                  <div className="text-sm font-bold text-emerald-400">{results.target}</div>
                </div>
                <div className="text-right">
                  <span className="text-xs text-slate-400">Xavfsizlik Bali:</span>
                  <div className="text-lg font-extrabold text-slate-100">
                    <span className={results.score > 70 ? 'text-emerald-400' : 'text-amber-400'}>
                      {results.score}/100
                    </span>
                  </div>
                </div>
              </div>

              <div className="space-y-3">
                <h3 className="text-xs font-semibold text-slate-400 uppercase tracking-wider">Topilgan Natijalar va Tavsiyalar</h3>
                {results.findings.map((finding, i) => (
                  <div key={i} className="p-4 bg-slate-950 rounded-xl border border-slate-800/80 space-y-2">
                    <div className="flex items-center justify-between">
                      <span className="text-sm font-bold text-slate-200 flex items-center gap-2">
                        {finding.severity === 'HIGH' && <AlertCircle className="w-4 h-4 text-red-400" />}
                        {finding.severity === 'MEDIUM' && <AlertCircle className="w-4 h-4 text-amber-400" />}
                        {finding.severity === 'LOW' && <CheckCircle2 className="w-4 h-4 text-emerald-400" />}
                        {finding.severity === 'INFO' && <Shield className="w-4 h-4 text-blue-400" />}
                        {finding.type}
                      </span>
                      <span
                        className={`text-[10px] font-extrabold px-2 py-0.5 rounded ${
                          finding.severity === 'HIGH'
                            ? 'bg-red-500/20 text-red-400 border border-red-500/30'
                            : finding.severity === 'MEDIUM'
                            ? 'bg-amber-500/20 text-amber-400 border border-amber-500/30'
                            : 'bg-emerald-500/20 text-emerald-400 border border-emerald-500/30'
                        }`}
                      >
                        {finding.severity}
                      </span>
                    </div>
                    <p className="text-xs text-slate-300">{finding.desc}</p>
                    <div className="text-xs text-emerald-400 bg-emerald-950/30 p-2.5 rounded-lg border border-emerald-500/20">
                      <strong>Tuzatish (Fix):</strong> {finding.fix}
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      )}

      {activeSubTab === 'port' && (
        <div className="bg-[#121824] p-6 rounded-2xl border border-slate-800 space-y-6">
          <div>
            <h2 className="text-base font-bold text-slate-100 flex items-center gap-2">
              <Server className="w-5 h-5 text-emerald-400" />
              Tarmoq Portlari Auditi (Nmap Simulator)
            </h2>
            <p className="text-xs text-slate-400 mt-1">
              Server yoki IP manzilining eng muhim portlarini tekshirish va xavfsizlik xatarlarini baholash.
            </p>
          </div>

          <form onSubmit={handlePortScan} className="flex flex-col sm:flex-row gap-3">
            <input
              type="text"
              value={host}
              onChange={(e) => setHost(e.target.value)}
              placeholder="IP manzil yoki Hostname (masalan: 192.168.1.1)"
              className="flex-1 bg-slate-950 border border-slate-800 rounded-xl px-4 py-3 text-sm text-slate-100 placeholder-slate-500 focus:outline-none focus:border-emerald-500"
            />
            <button
              type="submit"
              disabled={portLoading}
              className="px-6 py-3 rounded-xl bg-emerald-500 hover:bg-emerald-400 text-slate-950 font-bold transition-all flex items-center justify-center gap-2"
            >
              {portLoading ? <Terminal className="w-4 h-4 animate-spin" /> : <Terminal className="w-4 h-4" />}
              <span>Portlarni Skan Qilish</span>
            </button>
          </form>

          {portResults && (
            <div className="space-y-4 pt-4 border-t border-slate-800">
              <div className="flex items-center justify-between p-4 bg-slate-900 rounded-xl border border-slate-800 text-xs">
                <div>
                  <span className="text-slate-400">Nishon Xost:</span>
                  <div className="text-sm font-bold text-emerald-400">{portResults.host}</div>
                </div>
                <div className="text-right">
                  <span className="text-slate-400">Skanerlash Turi:</span>
                  <div className="text-slate-200 font-mono">{portResults.scanType}</div>
                </div>
              </div>

              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs text-slate-300">
                  <thead className="bg-slate-900 text-slate-400 font-semibold border-b border-slate-800">
                    <tr>
                      <th className="p-3">Port</th>
                      <th className="p-3">Xizmat (Service)</th>
                      <th className="p-3">Holat</th>
                      <th className="p-3">Xavfsizlik Bahosi</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/60">
                    {portResults.ports.map((p) => (
                      <tr key={p.port} className="hover:bg-slate-900/50">
                        <td className="p-3 font-mono text-emerald-400 font-bold">{p.port}</td>
                        <td className="p-3">{p.service}</td>
                        <td className="p-3">
                          <span
                            className={`px-2 py-0.5 rounded text-[10px] font-bold ${
                              p.status === 'OPEN'
                                ? 'bg-amber-500/20 text-amber-400 border border-amber-500/30'
                                : p.status === 'CLOSED'
                                ? 'bg-slate-800 text-slate-400'
                                : 'bg-emerald-500/20 text-emerald-400'
                            }`}
                          >
                            {p.status}
                          </span>
                        </td>
                        <td className="p-3 text-slate-400">{p.risk}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
