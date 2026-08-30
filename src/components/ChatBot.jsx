import React, { useState, useRef, useEffect } from 'react';
import { Send, Bot, User, ShieldCheck, AlertTriangle, Terminal, Sparkles, Copy, Check, RefreshCw } from 'lucide-react';

export default function ChatBot() {
  const [messages, setMessages] = useState([
    {
      id: 1,
      sender: 'bot',
      text: `Assalomu alaykum! Men sizning **KiberXavfsizlik va Etik Xakerlik AI Yordamchingizman**.\n\nSizga quyidagi sohalarda yordam bera olaman:\n- **OWASP Top 10** zaifliklar va ularni bartaraf etish\n- **Windows & Linux** serverlar xavfsizligini kuchaytirish (Hardening)\n- **Etik Penetration Testing** va Nmap / Wireshark qo'llanmasi\n- **Parollarni hashlash** va shifrlash standartlari\n\nSavolingizni yozing yoki pastdagi namunaviy savollardan birini tanlang!`,
      status: 'success',
      title: 'Kiberxavfsizlik Yordamchisi Ishga Tushdi'
    }
  ]);
  const [input, setInput] = useState('');
  const [loading, setLoading] = useState(false);
  const [copiedId, setCopiedId] = useState(null);
  const messagesEndRef = useRef(null);

  const quickPrompts = [
    "SQL Injeksiya va undan himoyalanish",
    "Windows tizimini xakerlardan himoyalash (Hardening)",
    "Nmap orqali portlarni tekshirish",
    "XSS zaifligini bartaraf etish",
    "Parollarni bcrypt orqali hashlash"
  ];

  const scrollToBottom = () => {
    messagesEndRef.current?.scrollIntoView({ behavior: 'smooth' });
  };

  useEffect(() => {
    scrollToBottom();
  }, [messages, loading]);

  const handleSend = async (textToSend) => {
    const messageText = textToSend || input;
    if (!messageText.trim() || loading) return;

    const userMsg = {
      id: Date.now(),
      sender: 'user',
      text: messageText
    };

    setMessages(prev => [...prev, userMsg]);
    if (!textToSend) setInput('');
    setLoading(true);

    try {
      const response = await fetch('/api/chat/message', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ message: messageText })
      });

      const data = await response.json();

      const botMsg = {
        id: Date.now() + 1,
        sender: 'bot',
        text: data.reply || "Tizim xatosi yuz berdi.",
        title: data.title,
        status: data.status
      };

      setMessages(prev => [...prev, botMsg]);
    } catch (err) {
      setMessages(prev => [
        ...prev,
        {
          id: Date.now() + 1,
          sender: 'bot',
          text: "Tarmoq bilan aloqa bog'lanishda xatolik yuz berdi. Iltimos qaytadan urinib ko'ring.",
          status: 'error'
        }
      ]);
    } finally {
      setLoading(false);
    }
  };

  const handleCopy = (id, text) => {
    navigator.clipboard.writeText(text);
    setCopiedId(id);
    setTimeout(() => setCopiedId(null), 2000);
  };

  const handleClear = () => {
    setMessages([
      {
        id: Date.now(),
        sender: 'bot',
        text: `Chat tozalandi. Kiberxavfsizlik bo'yicha savolingizni yuborishingiz mumkin.`,
        status: 'success'
      }
    ]);
  };

  return (
    <div className="flex flex-col h-[calc(100vh-140px)] min-h-[500px] max-w-5xl mx-auto bg-[#121824] rounded-2xl border border-slate-800 shadow-2xl overflow-hidden">
      {/* Header */}
      <div className="flex items-center justify-between px-6 py-4 bg-slate-900/90 border-b border-slate-800">
        <div className="flex items-center gap-3">
          <div className="w-3 h-3 rounded-full bg-emerald-500 animate-pulse"></div>
          <div>
            <h2 className="text-sm font-semibold text-slate-200 flex items-center gap-2">
              <Terminal className="w-4 h-4 text-emerald-400" />
              Etik Kiber-Yordamchi AI
            </h2>
            <p className="text-[11px] text-slate-400">OWASP, Pentesting, Hardening va Kriptografiya bilimlari</p>
          </div>
        </div>

        <button
          onClick={handleClear}
          className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-800/80 hover:bg-slate-700/80 text-xs text-slate-300 transition-all border border-slate-700/50"
          title="Chatni tozalash"
        >
          <RefreshCw className="w-3.5 h-3.5" />
          <span>Tozalash</span>
        </button>
      </div>

      {/* Messages List */}
      <div className="flex-1 overflow-y-auto p-4 md:p-6 space-y-4">
        {messages.map((msg) => (
          <div
            key={msg.id}
            className={`flex items-start gap-3 ${
              msg.sender === 'user' ? 'flex-row-reverse' : 'flex-row'
            }`}
          >
            {/* Avatar */}
            <div
              className={`w-9 h-9 rounded-xl flex items-center justify-center shrink-0 text-sm font-bold ${
                msg.sender === 'user'
                  ? 'bg-blue-600 text-white'
                  : msg.status === 'educational'
                  ? 'bg-amber-500/20 text-amber-400 border border-amber-500/30'
                  : 'bg-emerald-500/20 text-emerald-400 border border-emerald-500/30'
              }`}
            >
              {msg.sender === 'user' ? <User className="w-5 h-5" /> : <Bot className="w-5 h-5" />}
            </div>

            {/* Bubble */}
            <div
              className={`max-w-[85%] md:max-w-[75%] rounded-2xl p-4 text-sm leading-relaxed ${
                msg.sender === 'user'
                  ? 'bg-blue-600/90 text-white rounded-tr-none'
                  : msg.status === 'educational'
                  ? 'bg-amber-950/30 border border-amber-500/30 text-amber-100 rounded-tl-none'
                  : 'bg-slate-900 border border-slate-800 text-slate-200 rounded-tl-none shadow-lg'
              }`}
            >
              {msg.title && (
                <div className="flex items-center justify-between pb-2 mb-2 border-b border-slate-800/80">
                  <span className="text-xs font-semibold text-emerald-400 flex items-center gap-1.5">
                    {msg.status === 'educational' ? (
                      <AlertTriangle className="w-3.5 h-3.5 text-amber-400" />
                    ) : (
                      <ShieldCheck className="w-3.5 h-3.5 text-emerald-400" />
                    )}
                    {msg.title}
                  </span>
                  {msg.sender === 'bot' && (
                    <button
                      onClick={() => handleCopy(msg.id, msg.text)}
                      className="text-slate-400 hover:text-emerald-400 transition-colors p-1"
                      title="Nusxalash"
                    >
                      {copiedId === msg.id ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                    </button>
                  )}
                </div>
              )}

              {/* Message Content */}
              <div className="whitespace-pre-wrap font-sans space-y-2">
                {msg.text}
              </div>
            </div>
          </div>
        ))}

        {loading && (
          <div className="flex items-start gap-3">
            <div className="w-9 h-9 rounded-xl bg-emerald-500/20 border border-emerald-500/30 text-emerald-400 flex items-center justify-center">
              <Bot className="w-5 h-5 animate-pulse" />
            </div>
            <div className="bg-slate-900 border border-slate-800 rounded-2xl rounded-tl-none p-4 text-xs text-slate-400 flex items-center gap-2">
              <Sparkles className="w-4 h-4 text-emerald-400 animate-spin" />
              <span>Kiberxavfsizlik bo'yicha javob tayyorlanmoqda...</span>
            </div>
          </div>
        )}

        <div ref={messagesEndRef} />
      </div>

      {/* Quick Prompts */}
      <div className="px-4 py-2 bg-slate-900/50 border-t border-slate-800/80 overflow-x-auto">
        <div className="flex items-center gap-2 text-xs">
          <span className="text-slate-500 shrink-0 text-[11px]">Tavsiya:</span>
          {quickPrompts.map((prompt, idx) => (
            <button
              key={idx}
              onClick={() => handleSend(prompt)}
              className="shrink-0 px-2.5 py-1 rounded-full bg-slate-800 hover:bg-emerald-500/20 hover:text-emerald-300 text-slate-300 border border-slate-700/60 transition-all text-xs"
            >
              {prompt}
            </button>
          ))}
        </div>
      </div>

      {/* Input Box */}
      <div className="p-4 bg-slate-900 border-t border-slate-800">
        <form
          onSubmit={(e) => {
            e.preventDefault();
            handleSend();
          }}
          className="flex items-center gap-2"
        >
          <input
            type="text"
            value={input}
            onChange={(e) => setInput(e.target.value)}
            placeholder="Kiberxavfsizlik, SQLi, Nmap, Windows Hardening bo'yicha savol bering..."
            className="flex-1 bg-slate-950 border border-slate-800 rounded-xl px-4 py-3 text-sm text-slate-100 placeholder-slate-500 focus:outline-none focus:border-emerald-500 focus:ring-1 focus:ring-emerald-500 transition-all"
          />
          <button
            type="submit"
            disabled={!input.trim() || loading}
            className="px-5 py-3 rounded-xl bg-emerald-500 hover:bg-emerald-400 disabled:opacity-50 disabled:hover:bg-emerald-500 text-slate-950 font-semibold transition-all flex items-center justify-center shadow-lg shadow-emerald-500/20"
          >
            <Send className="w-4 h-4" />
          </button>
        </form>
      </div>
    </div>
  );
}
