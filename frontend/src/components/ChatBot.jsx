import React, { useState, useRef, useEffect } from 'react';
import axios from 'axios';

const API_BASE = 'http://localhost:8000';

const WELCOME = "Hi! I'm your PII Security Assistant 🛡️\nAsk me anything about your files, risk scores, or data privacy.";

function TypingDots() {
    return (
        <div className="flex items-center gap-1 px-3 py-2">
            {[0, 1, 2].map((i) => (
                <span
                    key={i}
                    className="w-2 h-2 rounded-full bg-gray-400"
                    style={{
                        animation: 'bounce 1.2s infinite',
                        animationDelay: `${i * 0.2}s`,
                    }}
                />
            ))}
        </div>
    );
}

function BotAvatar() {
    return (
        <div className="w-7 h-7 rounded-full bg-cyan-500/20 border border-cyan-500/40 flex items-center justify-center flex-shrink-0">
            <svg className="w-3.5 h-3.5 text-cyan-400" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2}
                    d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
            </svg>
        </div>
    );
}

export default function ChatBot() {
    const [open, setOpen] = useState(false);
    const [messages, setMessages] = useState([{ role: 'bot', text: WELCOME }]);
    const [input, setInput] = useState('');
    const [loading, setLoading] = useState(false);
    const bottomRef = useRef(null);
    const inputRef = useRef(null);
    const token = localStorage.getItem('token');

    useEffect(() => {
        if (open) {
            bottomRef.current?.scrollIntoView({ behavior: 'smooth' });
            setTimeout(() => inputRef.current?.focus(), 100);
        }
    }, [open, messages]);

    const sendMessage = async () => {
        const text = input.trim();
        if (!text || loading) return;

        setMessages((prev) => [...prev, { role: 'user', text }]);
        setInput('');
        setLoading(true);

        try {
            const res = await axios.post(
                `${API_BASE}/chat/message`,
                { message: text },
                { headers: { Authorization: `Bearer ${token}` } }
            );
            setMessages((prev) => [...prev, { role: 'bot', text: res.data.response }]);
        } catch (e) {
            const errMsg = e.response?.data?.detail || "I'm having trouble connecting. Please try again.";
            setMessages((prev) => [...prev, { role: 'bot', text: errMsg }]);
        } finally {
            setLoading(false);
        }
    };

    const handleKey = (e) => {
        if (e.key === 'Enter' && !e.shiftKey) {
            e.preventDefault();
            sendMessage();
        }
    };

    return (
        <>
            {/* ── Bounce keyframes ── */}
            <style>{`
                @keyframes bounce {
                    0%, 80%, 100% { transform: translateY(0); opacity: 0.4; }
                    40% { transform: translateY(-6px); opacity: 1; }
                }
                @keyframes chatSlideUp {
                    from { opacity: 0; transform: translateY(20px) scale(0.95); }
                    to   { opacity: 1; transform: translateY(0)   scale(1); }
                }
            `}</style>

            {/* ── Floating bubble button ── */}
            <button
                onClick={() => setOpen((o) => !o)}
                className="fixed bottom-6 right-6 z-[100] w-14 h-14 rounded-full shadow-xl flex items-center justify-center transition-all hover:scale-105 active:scale-95"
                style={{
                    background: 'linear-gradient(135deg, #06b6d4, #3b82f6)',
                    boxShadow: '0 4px 24px rgba(6,182,212,0.45)',
                }}
                title="PII Security Assistant"
            >
                {open ? (
                    <svg className="w-6 h-6 text-white" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                        <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M6 18L18 6M6 6l12 12" />
                    </svg>
                ) : (
                    <svg className="w-6 h-6 text-white" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                        <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2}
                            d="M8 10h.01M12 10h.01M16 10h.01M9 16H5a2 2 0 01-2-2V6a2 2 0 012-2h14a2 2 0 012 2v8a2 2 0 01-2 2h-5l-5 5v-5z" />
                    </svg>
                )}
                {/* Pulse ring */}
                {!open && (
                    <span className="absolute inset-0 rounded-full animate-ping opacity-20"
                        style={{ background: 'linear-gradient(135deg, #06b6d4, #3b82f6)' }} />
                )}
            </button>

            {/* ── Chat window ── */}
            {open && (
                <div
                    className="fixed bottom-24 right-6 z-[100] flex flex-col rounded-2xl border border-white/10 overflow-hidden shadow-2xl"
                    style={{
                        width: 350,
                        height: 450,
                        background: '#0f172a',
                        animation: 'chatSlideUp 0.22s ease-out',
                        boxShadow: '0 8px 40px rgba(0,0,0,0.6), 0 0 0 1px rgba(6,182,212,0.15)',
                    }}
                >
                    {/* Header */}
                    <div
                        className="flex items-center gap-3 px-4 py-3 flex-shrink-0"
                        style={{ background: 'linear-gradient(90deg, #0c1a2e, #0f2744)' }}
                    >
                        <BotAvatar />
                        <div className="flex-1 min-w-0">
                            <p className="text-sm font-semibold text-white">PII Security Assistant</p>
                            <div className="flex items-center gap-1">
                                <span className="w-1.5 h-1.5 rounded-full bg-cyan-400 animate-pulse" />
                                <span className="text-xs text-cyan-400">Online</span>
                            </div>
                        </div>
                        <button
                            onClick={() => setOpen(false)}
                            className="text-gray-500 hover:text-white transition-colors p-1 rounded"
                        >
                            <svg className="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                                <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M6 18L18 6M6 6l12 12" />
                            </svg>
                        </button>
                    </div>

                    {/* Messages */}
                    <div className="flex-1 overflow-y-auto px-3 py-3 space-y-3" style={{ scrollbarWidth: 'thin' }}>
                        {messages.map((msg, idx) => (
                            <div
                                key={idx}
                                className={`flex items-end gap-2 ${msg.role === 'user' ? 'flex-row-reverse' : 'flex-row'}`}
                            >
                                {msg.role === 'bot' && <BotAvatar />}
                                <div
                                    className="max-w-[80%] rounded-2xl px-3 py-2 text-sm leading-relaxed whitespace-pre-wrap"
                                    style={msg.role === 'user' ? {
                                        background: 'linear-gradient(135deg, #06b6d4, #3b82f6)',
                                        color: '#fff',
                                        borderBottomRightRadius: 4,
                                    } : {
                                        background: '#1e293b',
                                        color: '#e2e8f0',
                                        borderBottomLeftRadius: 4,
                                        border: '1px solid rgba(255,255,255,0.06)',
                                    }}
                                >
                                    {msg.text}
                                </div>
                            </div>
                        ))}

                        {loading && (
                            <div className="flex items-end gap-2">
                                <BotAvatar />
                                <div className="rounded-2xl" style={{
                                    background: '#1e293b',
                                    border: '1px solid rgba(255,255,255,0.06)',
                                    borderBottomLeftRadius: 4,
                                }}>
                                    <TypingDots />
                                </div>
                            </div>
                        )}
                        <div ref={bottomRef} />
                    </div>

                    {/* Input */}
                    <div
                        className="flex items-center gap-2 px-3 py-3 flex-shrink-0"
                        style={{ borderTop: '1px solid rgba(255,255,255,0.06)', background: '#0c1525' }}
                    >
                        <input
                            ref={inputRef}
                            type="text"
                            value={input}
                            onChange={(e) => setInput(e.target.value)}
                            onKeyDown={handleKey}
                            disabled={loading}
                            placeholder="Ask about files, risks, privacy..."
                            className="flex-1 bg-white/5 border border-white/10 rounded-xl px-3 py-2 text-sm text-white placeholder-gray-600 outline-none focus:border-cyan-500/40 transition-colors"
                        />
                        <button
                            onClick={sendMessage}
                            disabled={loading || !input.trim()}
                            className="w-9 h-9 rounded-xl flex items-center justify-center transition-all hover:scale-105 active:scale-95 disabled:opacity-40 disabled:cursor-not-allowed"
                            style={{ background: 'linear-gradient(135deg, #06b6d4, #3b82f6)' }}
                        >
                            <svg className="w-4 h-4 text-white" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                                <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2.5}
                                    d="M12 19l9 2-9-18-9 18 9-2zm0 0v-8" />
                            </svg>
                        </button>
                    </div>
                </div>
            )}
        </>
    );
}
