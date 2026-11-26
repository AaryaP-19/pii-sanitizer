import React from 'react';
import { useNavigate } from 'react-router-dom';

export default function Home() {
    const navigate = useNavigate();

    return (
        <div className="min-h-screen bg-cyber-bg flex flex-col justify-between overflow-x-hidden">
            {/* Top Navigation */}
            <header className="px-8 py-6 absolute w-full z-10 flex items-center justify-between">
                <div className="flex items-center gap-3">
                    <div className="w-10 h-10 rounded-xl bg-cyber-accent/10 border border-cyber-accent/30 flex items-center justify-center shadow-cyber-glow">
                        <svg className="w-5 h-5 text-cyber-accent" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                            <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.5} d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
                        </svg>
                    </div>
                    <div>
                        <span className="text-xl font-bold glow-text tracking-wide">PII Sanitizer</span>
                        <span className="text-cyber-green text-xs font-semibold ml-2 border border-cyber-green/30 px-2 py-0.5 rounded-full bg-cyber-green/10">v1.2.0</span>
                    </div>
                </div>

                <button
                    onClick={() => navigate('/login')}
                    className="btn-primary px-6 py-2.5 rounded-lg flex items-center gap-2 group animate-fade-in"
                >
                    Sign In Portal
                    <svg className="w-4 h-4 group-hover:translate-x-1 transition-transform" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                        <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M14 5l7 7m0 0l-7 7m7-7H3" />
                    </svg>
                </button>
            </header>

            {/* Hero Section */}
            <main className="flex-1 flex flex-col items-center justify-center relative mt-20 md:mt-0">

                {/* Background Decor */}
                <div className="absolute top-1/4 left-1/4 w-96 h-96 bg-cyber-accent/5 rounded-full blur-[100px] pointer-events-none" />
                <div className="absolute bottom-1/4 right-1/4 w-[500px] h-[500px] bg-cyber-blue/5 rounded-full blur-[120px] pointer-events-none" />

                <div className="max-w-4xl px-8 text-center animate-fade-in relative z-10">
                    <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full bg-cyber-blue/10 border border-cyber-blue/30 text-cyber-blue text-xs font-semibold uppercase tracking-wider mb-6">
                        <span className="w-2 h-2 rounded-full bg-cyber-blue animate-pulse" />
                        HackaMined 2026 Core Infrastructure
                    </div>

                    <h1 className="text-5xl md:text-7xl font-extrabold text-white mb-6 leading-tight tracking-tight drop-shadow-lg">
                        Zero-Trust Data <br />
                        <span className="text-transparent bg-clip-text bg-gradient-to-r from-cyber-accent via-cyber-blue to-cyber-green animate-gradient-x">
                            Sanitization Engine
                        </span>
                    </h1>

                    <p className="text-lg md:text-xl text-gray-400 max-w-2xl mx-auto mb-10 leading-relaxed">
                        Deploy enterprise-grade contextual masking across <strong className="text-gray-200">8+ file formats</strong> using bleeding-edge Regex heuristic algorithms and Google Gemini AI validation.
                    </p>

                    <div className="flex items-center justify-center gap-4">
                        <button
                            onClick={() => navigate('/login')}
                            className="bg-cyber-accent hover:bg-cyber-accent/90 text-cyber-bg font-bold py-4 px-10 rounded-xl shadow-cyber-glow transform hover:-translate-y-1 transition-all duration-200 text-lg flex items-center gap-3"
                        >
                            <svg className="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                                <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M13 10V3L4 14h7v7l9-11h-7z" />
                            </svg>
                            Launch Workspace
                        </button>
                    </div>
                </div>

                {/* Features Grid */}
                <div className="grid grid-cols-1 md:grid-cols-3 gap-6 max-w-6xl w-full px-8 mt-24 mb-16 animate-slide-up relative z-10">

                    <div className="card hover:-translate-y-2 transition-transform duration-300 border border-cyber-border hover:border-cyber-blue/50 bg-cyber-card/80 backdrop-blur-sm">
                        <div className="w-12 h-12 rounded-xl bg-cyber-blue/10 flex items-center justify-center mb-5 text-cyber-blue">
                            <svg className="w-6 h-6" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                                <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M9 12l2 2 4-4m5.618-4.016A11.955 11.955 0 0112 2.944a11.955 11.955 0 01-8.618 3.04A12.02 12.02 0 003 9c0 5.591 3.824 10.29 9 11.622 5.176-1.332 9-6.03 9-11.622 0-1.042-.133-2.052-.382-3.016z" />
                            </svg>
                        </div>
                        <h3 className="text-lg font-bold text-white mb-2">Contextual Exemption Map</h3>
                        <p className="text-gray-400 text-sm leading-relaxed">
                            Role-based structural masking across <span className="text-gray-300 font-semibold">6 domains</span> (Medical, Legal, HR, etc.) ensuring doctors see MRNs while vendors do not.
                        </p>
                    </div>

                    <div className="card hover:-translate-y-2 transition-transform duration-300 border border-cyber-border hover:border-cyber-accent/50 bg-cyber-card/80 backdrop-blur-sm">
                        <div className="w-12 h-12 rounded-xl bg-cyber-accent/10 flex items-center justify-center mb-5 text-cyber-accent">
                            <svg className="w-6 h-6" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                                <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M4 7v10c0 2.21 3.582 4 8 4s8-1.79 8-4V7M4 7c0 2.21 3.582 4 8 4s8-1.79 8-4M4 7c0-2.21 3.582-4 8-4s8 1.79 8 4m0 5c0 2.21-3.582 4-8 4s-8-1.79-8-4" />
                            </svg>
                        </div>
                        <h3 className="text-lg font-bold text-white mb-2">SQL & Array Extraction</h3>
                        <p className="text-gray-400 text-sm leading-relaxed">
                            Detects exact schemas in nested structures. Parses SQL <span className="text-gray-300 font-mono text-xs bg-gray-800 p-0.5 rounded">VALUES</span> block arrays natively without schema corruption.
                        </p>
                    </div>

                    <div className="card hover:-translate-y-2 transition-transform duration-300 border border-cyber-border hover:border-cyber-green/50 bg-cyber-card/80 backdrop-blur-sm">
                        <div className="w-12 h-12 rounded-xl bg-cyber-green/10 flex items-center justify-center mb-5 text-cyber-green">
                            <svg className="w-6 h-6" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                                <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M19.428 15.428a2 2 0 00-1.022-.547l-2.387-.477a6 6 0 00-3.86.517l-.318.158a6 6 0 01-3.86.517L6.05 15.21a2 2 0 00-1.806.547M8 4h8l-1 1v5.172a2 2 0 00.586 1.414l5 5c1.26 1.26.367 3.414-1.415 3.414H4.828c-1.782 0-2.674-2.154-1.414-3.414l5-5A2 2 0 009 10.172V5L8 4z" />
                            </svg>
                        </div>
                        <h3 className="text-lg font-bold text-white mb-2">Google Gemini Analytics</h3>
                        <p className="text-gray-400 text-sm leading-relaxed">
                            Employs single-batch conversational AI scanning pre-caches for fuzzy data markers like Human Names & Freeform Addresses.
                        </p>
                    </div>

                </div>
            </main>

            {/* Footer */}
            <footer className="w-full text-center py-6 border-t border-cyber-border/50 text-gray-500 text-sm relative z-10">
                <p>Designed for HackaMined 2026. Data Security & Privacy Track.</p>
            </footer>
        </div>
    );
}
