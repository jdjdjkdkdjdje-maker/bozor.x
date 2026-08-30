import React, { useState } from 'react';
import Navbar from './components/Navbar';
import ChatBot from './components/ChatBot';
import Scanner from './components/Scanner';
import SecurityTools from './components/SecurityTools';
import Courses from './components/Courses';
import PwaInstaller from './components/PwaInstaller';
import { ShieldCheck, Heart } from 'lucide-react';

export default function App() {
  const [activeTab, setActiveTab] = useState('chat');

  return (
    <div className="min-h-screen bg-[#0a0d14] text-slate-100 flex flex-col justify-between selection:bg-emerald-500 selection:text-black">
      <div>
        <Navbar activeTab={activeTab} setActiveTab={setActiveTab} />

        <main className="p-4 md:p-6">
          {activeTab === 'chat' && <ChatBot />}
          {activeTab === 'scanner' && <Scanner />}
          {activeTab === 'tools' && <SecurityTools />}
          {activeTab === 'courses' && <Courses />}
          {activeTab === 'apk' && <PwaInstaller />}
        </main>
      </div>

      <footer className="border-t border-slate-800/80 bg-slate-950/80 py-4 px-6 text-center text-xs text-slate-500">
        <div className="max-w-7xl mx-auto flex flex-col sm:flex-row items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <ShieldCheck className="w-4 h-4 text-emerald-400" />
            <span>CyberSec AI Platform - Etik Xakerlik va Kiberxavfsizlik Yordamchisi</span>
          </div>
          <div>
            <span>O'zbek tili va xalqaro kiberxavfsizlik standartlariga moslangan</span>
          </div>
        </div>
      </footer>
    </div>
  );
}
