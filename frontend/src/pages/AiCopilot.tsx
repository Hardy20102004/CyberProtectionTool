import React, { useState } from 'react';
import { api } from '@/services/api';
import { Bot, Send, ShieldAlert, Sparkles, Cpu, Terminal } from 'lucide-react';
import { motion } from 'framer-motion';

interface ChatMessage {
  id: string;
  sender: 'USER' | 'COPILOT';
  text: string;
  timestamp: string;
}

export const AiCopilot: React.FC = () => {
  const [messages, setMessages] = useState<ChatMessage[]>([
    {
      id: '1',
      sender: 'COPILOT',
      text: 'Greetings, Commander. I am AEGIS AI Copilot (Natural Language Reasoning Engine v2). I synthesize telemetry from our multi-OS agent fleet, evaluate PyTorch Zero-Day reconstruction loss, and provide actionable SOAR containment recommendations. How can I assist with your investigation today?',
      timestamp: new Date().toLocaleTimeString()
    }
  ]);
  const [input, setInput] = useState('');
  const [loading, setLoading] = useState(false);

  const quickPrompts = [
    'Explain MITRE T1003 OS Credential Dumping and mitigation',
    'What happens when I trigger Host Isolation on a Linux endpoint?',
    'Analyze current zero-day PyTorch Autoencoder anomalies',
    'Suggest containment steps for suspicious encoded PowerShell'
  ];

  const handleSend = async (queryText: string) => {
    if (!queryText.trim()) return;

    const userMsg: ChatMessage = {
      id: Date.now().toString(),
      sender: 'USER',
      text: queryText,
      timestamp: new Date().toLocaleTimeString()
    };
    setMessages((prev) => [...prev, userMsg]);
    setInput('');
    setLoading(true);

    try {
      const res = await api.post<{ query: string; response: string }>('/siem/ai/query', {
        query: queryText
      });
      const aiMsg: ChatMessage = {
        id: (Date.now() + 1).toString(),
        sender: 'COPILOT',
        text: res.data.response,
        timestamp: new Date().toLocaleTimeString()
      };
      setMessages((prev) => [...prev, aiMsg]);
    } catch (e) {
      const errMsg: ChatMessage = {
        id: (Date.now() + 1).toString(),
        sender: 'COPILOT',
        text: 'Error connecting to AI Threat Copilot inference server.',
        timestamp: new Date().toLocaleTimeString()
      };
      setMessages((prev) => [...prev, errMsg]);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-6 max-w-5xl mx-auto">
      {/* Header */}
      <div>
        <h1 className="text-xl font-bold font-mono text-white flex items-center gap-2">
          <Bot className="w-6 h-6 text-purple-400" />
          <span>NATURAL LANGUAGE AI THREAT COPILOT</span>
        </h1>
        <p className="text-xs text-slate-400 mt-1">
          Interactive Transformer reasoning engine integrated with MITRE ATT&CK matrix and SOAR workflows.
        </p>
      </div>

      {/* Chat Window */}
      <div className="glass-panel border border-cyber-border flex flex-col h-[65vh]">
        {/* Messages list */}
        <div className="flex-1 p-6 overflow-y-auto space-y-4 font-mono text-xs">
          {messages.map((msg) => (
            <motion.div
              key={msg.id}
              initial={{ opacity: 0, y: 10 }}
              animate={{ opacity: 1, y: 0 }}
              className={`flex gap-3 ${msg.sender === 'USER' ? 'justify-end' : 'justify-start'}`}
            >
              {msg.sender === 'COPILOT' && (
                <div className="w-8 h-8 rounded-lg bg-purple-950 border border-purple-500/50 flex items-center justify-center shrink-0">
                  <Bot className="w-4 h-4 text-purple-400" />
                </div>
              )}

              <div className={`max-w-2xl p-4 rounded-xl leading-relaxed whitespace-pre-wrap ${
                msg.sender === 'USER'
                  ? 'bg-gradient-to-r from-cyan-600 to-blue-600 text-white font-sans font-medium rounded-br-none shadow-lg'
                  : 'bg-cyber-bg/90 border border-cyber-border text-slate-200 rounded-bl-none font-mono shadow-md'
              }`}>
                {msg.text}
                <span className={`block text-[10px] mt-2 ${msg.sender === 'USER' ? 'text-cyan-200' : 'text-slate-500'}`}>
                  {msg.timestamp}
                </span>
              </div>
            </motion.div>
          ))}
          {loading && (
            <div className="flex items-center gap-3 text-purple-400 animate-pulse pl-2 font-mono">
              <Sparkles className="w-4 h-4 animate-spin" />
              <span>Synthesizing multi-tier threat intelligence...</span>
            </div>
          )}
        </div>

        {/* Quick Prompts */}
        <div className="p-3 bg-cyber-bg/60 border-t border-cyber-border/60 flex flex-wrap gap-2">
          {quickPrompts.map((qp, idx) => (
            <button
              key={idx}
              onClick={() => handleSend(qp)}
              className="px-2.5 py-1 rounded bg-cyber-card border border-cyber-border hover:border-purple-500/50 text-[11px] font-mono text-slate-300 transition-colors"
            >
              {qp}
            </button>
          ))}
        </div>

        {/* Input Bar */}
        <form
          onSubmit={(e) => { e.preventDefault(); handleSend(input); }}
          className="p-4 bg-cyber-card border-t border-cyber-border flex items-center gap-3"
        >
          <input
            type="text"
            value={input}
            onChange={(e) => setInput(e.target.value)}
            placeholder="Ask AI Copilot about zero-day telemetry, MITRE tactics, or containment playbooks..."
            className="flex-1 bg-cyber-bg border border-cyber-border rounded-lg px-4 py-3 text-sm font-mono text-slate-100 focus:outline-none focus:border-purple-400"
          />
          <button
            type="submit"
            disabled={loading || !input.trim()}
            className="cyber-button px-6 py-3 font-mono disabled:opacity-40"
          >
            <Send className="w-4 h-4" />
            <span>Send</span>
          </button>
        </form>
      </div>
    </div>
  );
};
