import React, { useState } from 'react';
import { GraduationCap, ShieldCheck, Terminal, Cpu, Network, Lock, BookOpen, ChevronRight, Award } from 'lucide-react';

export default function Courses() {
  const [activeCourse, setActiveCourse] = useState(0);

  const courses = [
    {
      id: 1,
      title: "1. Etik Xakerlik va Qonunchilik Esaslari",
      icon: <GraduationCap className="w-5 h-5 text-emerald-400" />,
      desc: "Etik xakerlikning huquqiy va axloqiy chegaralari, Penetration Testing bosqichlari (Reconnaissance, Scanning, Exploitation, Reporting).",
      modules: [
        "Etik xaker (White Hat) va Kiberjinoyatchi (Black Hat) farqlari",
        "Axborot yig'ish (Reconnaissance & OSINT) usullari",
        "Mas'uliyatli kashfiyot (Responsible Vulnerability Disclosure) tartibi",
        "Kiberxavfsizlik sohasida xalqaro sertifikatlar (CEH, OSCP, CompTIA Security+)"
      ]
    },
    {
      id: 2,
      title: "2. Web Ilovalar Xavfsizligi (OWASP Top 10)",
      icon: <ShieldCheck className="w-5 h-5 text-emerald-400" />,
      desc: "Veb-saytlar va API larning eng xavfli 10 ta zaifliklari va ulardan amaliy himoyalanish.",
      modules: [
        "A01: Broken Access Control (Huquqlarni noto'g'ri boshqarish)",
        "A02: Cryptographic Failures (Shifrlash xatolari)",
        "A03: Injection (SQL Injeksiya va Command Injection)",
        "A05: Security Misconfiguration (Xavfsizlik sozlamalari xatolari)",
        "A07: Identification and Authentication Failures"
      ]
    },
    {
      id: 3,
      title: "3. Windows va Linux Tizimlarini Hardening Qilish",
      icon: <Terminal className="w-5 h-5 text-emerald-400" />,
      desc: "Operatsion tizimlarni xakerlar hujumidan himoyalash va audit o'tkazish.",
      modules: [
        "Linux SSH kalitlari orqali autentifikatsiya va Fail2Ban o'rnatish",
        "Windows Group Policy va Firewall (Netsh) qoidalarini sozlash",
        "Fayl huquqlari (chmod, chown, ACL) va Privileged Access Management",
        "Tizim loglarini (Syslog, Windows Event Viewer) tahlil qilish"
      ]
    },
    {
      id: 4,
      title: "4. Tarmoq Xavfsizligi va Wireshark Tahlili",
      icon: <Network className="w-5 h-5 text-emerald-400" />,
      desc: "Kompyuter tarmoqlari paketlarini ushlash, tahlil qilish va shifrlash.",
      modules: [
        "OSI modeli va TCP/IP sarlavhalari tuzilishi",
        "Wireshark yordamida tarmoq paketlarini tahlil qilish",
        "Man-in-the-Middle (MitM) va ARP Spoofing dan himoya",
        "VPN va TLS/SSL shifrlangan tunnellar"
      ]
    }
  ];

  return (
    <div className="max-w-5xl mx-auto space-y-6">
      <div className="bg-[#121824] p-6 rounded-2xl border border-slate-800">
        <div className="flex items-center gap-3">
          <div className="p-3 bg-emerald-500/10 rounded-xl border border-emerald-500/20 text-emerald-400">
            <Award className="w-6 h-6" />
          </div>
          <div>
            <h2 className="text-lg font-bold text-slate-100">Etik Xakerlik va Kiberxavfsizlik Ta'lim Dasturi</h2>
            <p className="text-xs text-slate-400">Noldan professional darajagacha kiberxavfsizlik bilimlarini egallang.</p>
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
        {/* Course Sidebar */}
        <div className="space-y-3">
          {courses.map((course, idx) => (
            <button
              key={course.id}
              onClick={() => setActiveCourse(idx)}
              className={`w-full text-left p-4 rounded-xl border transition-all space-y-2 ${
                activeCourse === idx
                  ? 'bg-emerald-500/10 border-emerald-500/50 text-slate-100 shadow-lg shadow-emerald-500/10'
                  : 'bg-[#121824] border-slate-800 text-slate-400 hover:text-slate-200 hover:bg-slate-900'
              }`}
            >
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-2">
                  {course.icon}
                  <span className="text-xs font-bold text-slate-200">{course.title}</span>
                </div>
                <ChevronRight className={`w-4 h-4 transition-transform ${activeCourse === idx ? 'rotate-90 text-emerald-400' : ''}`} />
              </div>
            </button>
          ))}
        </div>

        {/* Course Details */}
        <div className="md:col-span-2 bg-[#121824] p-6 rounded-2xl border border-slate-800 space-y-6">
          <div className="space-y-2">
            <h3 className="text-base font-bold text-emerald-400">{courses[activeCourse].title}</h3>
            <p className="text-xs text-slate-300 leading-relaxed">{courses[activeCourse].desc}</p>
          </div>

          <div className="space-y-3 pt-4 border-t border-slate-800">
            <h4 className="text-xs font-semibold text-slate-400 uppercase tracking-wider">Modul Darslari:</h4>
            <div className="space-y-2">
              {courses[activeCourse].modules.map((mod, i) => (
                <div key={i} className="flex items-start gap-3 p-3 bg-slate-950 rounded-xl border border-slate-800/80 text-xs text-slate-200">
                  <div className="w-5 h-5 rounded-full bg-emerald-500/20 border border-emerald-500/30 text-emerald-400 flex items-center justify-center shrink-0 text-[10px] font-bold">
                    {i + 1}
                  </div>
                  <span>{mod}</span>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
