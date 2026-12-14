import React, { useEffect, useMemo, useRef, useState } from 'react';
import { createRoot } from 'react-dom/client';
import { Activity, ArrowDownRight, ArrowRight, ArrowUpRight, BadgeCheck, Check, CheckCircle2, ChevronRight, CircleHelp, ClipboardCheck, Download, ExternalLink, Eye, EyeOff, Fingerprint, Globe2, KeyRound, LayoutDashboard, LockKeyhole, Menu, RefreshCw, ScanSearch, Shield, ShieldAlert, ShieldCheck, Sparkles, X } from 'lucide-react';
import { findBreachCount, makeMaskedReport, scanText, sha1Hex, strengthFor } from './security.js';
import './style.css';

const API = `${window.location.protocol}//${window.location.hostname}:8080`;
const SAMPLE = 'Contact: alex@example.com\nPhone: +91 9876543210\nIdentity reference: 1234 5678 9012\nPAN: ABCDE1234F';
function App() {
  const [view, setView] = useState('overview');
  const [text, setText] = useState(SAMPLE);
  const [findings, setFindings] = useState([]);
  const [hasScanned, setHasScanned] = useState(false);
  const [password, setPassword] = useState('');
  const [visible, setVisible] = useState(false);
  const [breach, setBreach] = useState({ state: 'idle', count: 0 });
  const [intelligence, setIntelligence] = useState({ state: 'idle', advisories: [], fetchedAt: null });
  const [intelligenceRefresh, setIntelligenceRefresh] = useState(0);
  const [mobileOpen, setMobileOpen] = useState(false);
  const breachRequest = useRef(0);
  const breachController = useRef(null);
  const strength = useMemo(() => strengthFor(password), [password]);
  const activeFindings = hasScanned ? findings : [];
  const score = hasScanned ? Math.max(0, 100 - activeFindings.reduce((total, item) => total + ({ Critical: 35, High: 22, Moderate: 12 }[item.severity]), 0)) : null;
  const criticalCount = activeFindings.filter(item => item.severity === 'Critical').length;
  const actionItems = [
    ...(!hasScanned ? [{ title: 'Run a private text scan', detail: 'Look for exposed identifiers before sharing', icon: ScanSearch, tone: 'blue', view: 'scan' }] : []),
    ...(criticalCount ? [{ title: 'Remove high impact identifiers', detail: `${criticalCount} critical match${criticalCount > 1 ? 'es' : ''} need attention`, icon: ShieldAlert, tone: 'red', view: 'scan' }] : []),
    ...(activeFindings.some(item => item.type === 'Email address') ? [{ title: 'Switch to an email alias', detail: 'Keep your primary inbox private when signing up', icon: Fingerprint, tone: 'amber', view: 'scan' }] : []),
    ...(activeFindings.some(item => item.type === 'Phone number') ? [{ title: 'Limit phone number visibility', detail: 'Remove it from public profiles and shared documents', icon: LockKeyhole, tone: 'amber', view: 'scan' }] : []),
    ...(activeFindings.some(item => item.type === 'PAN-like identifier') ? [{ title: 'Protect your tax identifier', detail: 'Remove PAN details from public and broadly shared files', icon: Fingerprint, tone: 'amber', view: 'scan' }] : []),
    ...(!password ? [{ title: 'Review password strength', detail: 'Build a long, unique passphrase for every account', icon: KeyRound, tone: 'mint', view: 'password' }] : strength.score < 5 ? [{ title: 'Upgrade your password', detail: 'Use a longer, unique passphrase and a password manager', icon: KeyRound, tone: 'blue', view: 'password' }] : []),
    ...(password && breach.state === 'idle' ? [{ title: 'Check for known breaches', detail: 'Check a partial password hash without revealing the password', icon: ShieldCheck, tone: 'mint', view: 'password' }] : []),
    ...(password && breach.state === 'error' ? [{ title: 'Retry the breach check', detail: 'The lookup was unavailable; retry when your connection is ready', icon: Shield, tone: 'blue', view: 'password' }] : []),
    ...(breach.state === 'done' && breach.count > 0 ? [{ title: 'Replace a compromised password', detail: `This password appears ${breach.count.toLocaleString()} times in the known corpus`, icon: ShieldAlert, tone: 'red', view: 'password' }] : []),
  ];
  const checksLookGood = hasScanned && findings.length === 0 && password && strength.score >= 5 && breach.state === 'done' && breach.count === 0;

  useEffect(() => {
    if (view !== 'intelligence') return undefined;
    const controller = new AbortController();
    let active = true;
    const timeoutId = window.setTimeout(() => controller.abort(), 20000);
    setIntelligence(current => ({ ...current, state: 'loading' }));
    fetch(`${API}/api/v1/intelligence/cert-in`, { signal: controller.signal })
      .then(response => {
        if (!response.ok) throw new Error('CERT-In advisories are temporarily unavailable.');
        return response.json();
      })
      .then(data => {
        if (!Array.isArray(data.advisories)) throw new Error('Invalid advisory response.');
        if (active) setIntelligence({ state: 'ready', advisories: data.advisories, fetchedAt: data.fetchedAt });
      })
      .catch(() => {
        if (active) setIntelligence(current => ({ ...current, state: 'error' }));
      });
    return () => { active = false; controller.abort(); window.clearTimeout(timeoutId); };
  }, [view, intelligenceRefresh]);

  function runScan() { setFindings(scanText(text)); setHasScanned(true); }
  function downloadReport() {
    const report = makeMaskedReport(findings, score);
    const link = document.createElement('a');
    const url = URL.createObjectURL(new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' }));
    link.href = url;
    link.download = 'data-defender-report.json';
    document.body.appendChild(link);
    link.click();
    link.remove();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  }
  async function checkBreach() {
    if (!password) return;
    const requestId = ++breachRequest.current;
    breachController.current?.abort();
    const controller = new AbortController();
    breachController.current = controller;
    const timeoutId = window.setTimeout(() => controller.abort(), 8000);
    setBreach({ state: 'checking', count: 0 });
    try {
      const hash = await sha1Hex(password);
      if (requestId !== breachRequest.current) return;
      const response = await fetch(`${API}/api/v1/passwords/range/${hash.slice(0, 5)}`, { signal: controller.signal });
      if (!response.ok) throw new Error('The breach lookup is temporarily unavailable.');
      const body = await response.text();
      const count = findBreachCount(body, hash.slice(5));
      if (requestId === breachRequest.current) setBreach({ state: 'done', count });
    } catch {
      if (requestId === breachRequest.current) setBreach({ state: 'error', count: 0 });
    } finally {
      window.clearTimeout(timeoutId);
      if (breachController.current === controller) breachController.current = null;
    }
  }
  function changeView(next) { setView(next); setMobileOpen(false); }

  const nav = [
    { id: 'overview', label: 'Overview', icon: LayoutDashboard },
    { id: 'scan', label: 'Privacy scan', icon: ScanSearch },
    { id: 'password', label: 'Password lab', icon: KeyRound },
    { id: 'intelligence', label: 'India threat intel', icon: Globe2 },
    { id: 'actions', label: 'Action plan', icon: ClipboardCheck, badge: actionItems.length || null },
  ];
  return <div className="app-shell">
    <aside className={`sidebar ${mobileOpen ? 'open' : ''}`}>
      <a className="brand" href="#overview" onClick={() => changeView('overview')}><span className="brand-mark"><ShieldCheck size={21}/></span><span><b>DATA DEFENDER</b><small>PERSONAL SECURITY</small></span></a>
      <div className="side-label">WORKSPACE</div>
      <nav>{nav.map(({ id, label, icon: Icon, badge }) => <button key={id} className={`nav-item ${view === id ? 'selected' : ''}`} onClick={() => changeView(id)}><Icon size={17}/><span>{label}</span>{badge ? <i>{badge}</i> : null}</button>)}</nav>
      <div className="sidebar-spacer"/>
      <div className="privacy-card"><div className="privacy-icon"><LockKeyhole size={16}/></div><b>Your data stays yours</b><p>Text scans and password scoring happen in this browser.</p><div className="privacy-live"><span/> LOCAL PROCESSING ACTIVE</div></div>
      <div className="side-footer"><span>DATA DEFENDER</span><span>DEMO BUILD · 01</span></div>
    </aside>
    <div className="main-column">
      <header className="topbar"><button className="mobile-menu" onClick={() => setMobileOpen(!mobileOpen)} aria-label="Toggle menu">{mobileOpen ? <X size={20}/> : <Menu size={20}/>}</button><div className="breadcrumb">Workspace <ChevronRight size={14}/> <b>{nav.find(item => item.id === view)?.label}</b></div><div className="topbar-right"><span className="secure-label"><span/> PRIVATE SESSION</span><div className="avatar">DD</div></div></header>
      <main className="content">
        {view === 'overview' && <>
          <section className="welcome-row"><div><div className="eyebrow"><Sparkles size={13}/> YOUR PRIVACY, MADE VISIBLE</div><h1>Good morning.<br/><span>Let’s secure your data.</span></h1><p className="lead">A clear, private-first checkup for the information you share and the passwords you rely on.</p></div><div className="welcome-art"><div className="art-glow"/><div className="art-ring ring-one"/><div className="art-ring ring-two"/><div className="art-shield"><ShieldCheck size={58}/></div><div className="art-chip chip-top"><span/> PRIVATE BY DESIGN</div><div className="art-chip chip-bottom"><Activity size={13}/> YOUR CONTROL, ALWAYS</div></div></section>
          <section className="metric-grid"><article className="metric-card score-card"><div className="metric-heading"><span>PRIVACY HEALTH</span><CircleHelp size={15}/></div><div className="score-layout"><div className={`score-ring ${score !== null && score < 60 ? 'score-warn' : ''}`} style={{ '--score': `${score ?? 100}%` }}><div><b>{score ?? '—'}</b><small>{score === null ? 'NOT RUN' : 'OUT OF 100'}</small></div></div><div className="score-copy"><b>{score === null ? 'Your baseline is ready' : score >= 80 ? 'Looking good' : 'A few things need attention'}</b><p>{score === null ? 'Run a local scan to get your personal privacy snapshot.' : `Based on ${findings.length} potential match${findings.length === 1 ? '' : 'es'} in your sample.`}</p><button className="text-link" onClick={() => changeView('scan')}>{score === null ? 'Start first scan' : 'Review findings'} <ArrowRight size={14}/></button></div></div></article>
            <article className="metric-card"><div className="metric-heading"><span>IDENTIFIERS FOUND</span><Fingerprint size={16}/></div><div className="metric-value">{hasScanned ? findings.length.toString().padStart(2, '0') : '—'}</div><div className="metric-foot"><span className={`metric-dot ${criticalCount ? 'dot-red' : ''}`}/>{hasScanned ? `${criticalCount} critical · ${findings.length - criticalCount} other` : 'Waiting for your first scan'}</div></article>
            <article className="metric-card"><div className="metric-heading"><span>PASSWORD CHECK</span><KeyRound size={16}/></div><div className="metric-value metric-word">{password ? strength.label : 'Ready'}</div><div className="metric-foot"><span className="metric-dot"/>{breach.state === 'done' ? breach.count ? 'Known compromised password' : 'No corpus match found' : 'Score and check a password'}</div></article></section>
          <section className="section-title"><div><span className="eyebrow">PICK UP WHERE YOU LEFT OFF</span><h2>Your security toolkit</h2></div><button className="subtle-link" onClick={() => changeView('actions')}>View action plan <ArrowRight size={14}/></button></section>
          <section className="tool-grid"><button className="tool-card" onClick={() => changeView('scan')}><div className="tool-icon violet"><ScanSearch size={20}/></div><div className="tool-tag">01 · LOCAL ONLY</div><h3>Privacy scan</h3><p>Find sensitive details in text before you share it. Your words never leave this device.</p><span className="tool-action">Scan sample <ArrowUpRight size={15}/></span><div className="tool-decoration dec-scan"><ScanSearch size={66}/></div></button><button className="tool-card" onClick={() => changeView('password')}><div className="tool-icon mint"><KeyRound size={20}/></div><div className="tool-tag">02 · K-ANONYMITY</div><h3>Password lab</h3><p>Estimate password strength privately and check a partial hash against known breaches.</p><span className="tool-action">Check a password <ArrowUpRight size={15}/></span><div className="tool-decoration dec-key"><KeyRound size={66}/></div></button></section>
          <section className="bottom-grid"><div className="insight-card"><div className="insight-icon"><Sparkles size={17}/></div><div><div className="eyebrow">A SMALL CHANGE, A BIG WIN</div><h3>Make your next password a passphrase.</h3><p>Four unrelated words are easier to remember and harder to guess. Use a password manager to keep every account unique.</p></div><button onClick={() => changeView('password')} aria-label="Open password lab"><ArrowRight size={17}/></button></div><div className="trust-card"><BadgeCheck size={19}/><div><b>Privacy is built in</b><p>No account. No database. No raw password transmission.</p></div></div></section>
        </>}
        {view === 'scan' && <><section className="page-heading"><div className="eyebrow"><ScanSearch size={13}/> LOCAL TEXT ANALYSIS</div><h1>Privacy scan</h1><p>Check text for personal identifiers before sharing it. Analysis stays on this device.</p></section><section className="scan-layout"><div className="panel editor-panel"><div className="panel-head"><div><span className="panel-kicker">YOUR TEXT</span><h2>What would you like to review?</h2></div><span className="local-pill"><span/> NEVER UPLOADED</span></div><textarea value={text} maxLength={12000} onChange={event => { setText(event.target.value); setFindings([]); setHasScanned(false); }} placeholder="Paste a sample of text here…"/><div className="editor-footer"><span>{text.length.toLocaleString()} / 12,000 characters</span><button onClick={() => { setText(SAMPLE); setFindings([]); setHasScanned(false); }}>Load safe demo sample</button></div><button className="primary-button" disabled={!text.trim()} onClick={runScan}><ScanSearch size={16}/> Scan text on this device <ArrowRight size={16}/></button><div className="notice"><LockKeyhole size={15}/><span>Use synthetic or redacted examples for demos. This tool checks only what you paste here; it does not search the internet.</span></div></div><div className="panel findings-panel"><div className="panel-head"><div><span className="panel-kicker">SCAN RESULTS</span><h2>{hasScanned ? findings.length ? `${findings.length} potential match${findings.length === 1 ? '' : 'es'}` : 'No patterns detected' : 'Your results will appear here'}</h2></div>{hasScanned && <span className={`risk-pill ${criticalCount ? 'risk-high' : ''}`}>{criticalCount ? 'REVIEW NEEDED' : 'LOW EXPOSURE'}</span>}</div>{!hasScanned ? <div className="empty-results"><div className="empty-illustration"><ScanSearch size={28}/></div><b>Ready when you are</b><p>Detected patterns will appear with masked previews and practical next steps.</p></div> : findings.length === 0 ? <div className="empty-results good"><CheckCircle2 size={30}/><b>No supported patterns found</b><p>A clean scan is not proof that your text or identity has no exposure elsewhere.</p></div> : <><div className="findings-list">{findings.map((item, index) => <article className="finding-row" key={`${item.type}-${item.start}-${index}`}><span className={`finding-mark ${item.severity.toLowerCase()}`}><ShieldAlert size={15}/></span><div className="finding-content"><div className="finding-title">{item.type}<span className={`severity-label ${item.severity.toLowerCase()}`}>{item.severity}</span></div><code>{item.preview}</code><p>{item.tip}</p><small>LINE {item.line}</small></div></article>)}</div><button className="secondary-button report-button" onClick={downloadReport}><Download size={15}/> Download masked report</button></>}</div></section></>}
        {view === 'password' && <><section className="page-heading"><div className="eyebrow"><KeyRound size={13}/> PASSWORD LAB</div><h1>Check. Strengthen. Protect.</h1><p>Strength is estimated locally. Breach lookup uses k-anonymity; your password never leaves the browser.</p></section><section className="password-layout"><div className="panel password-panel"><div className="panel-head"><div><span className="panel-kicker">STRENGTH ESTIMATE</span><h2>Test a password</h2></div><span className="local-pill"><span/> LOCAL ONLY</span></div><label htmlFor="password-entry" className="input-label">PASSWORD</label><div className="password-input"><input id="password-entry" type={visible ? 'text' : 'password'} autoComplete="new-password" value={password} onChange={event => { breachRequest.current++; breachController.current?.abort(); breachController.current = null; setPassword(event.target.value); setBreach({ state: 'idle', count: 0 }); }} placeholder="Enter a test password"/><button onClick={() => setVisible(!visible)} aria-label={visible ? 'Hide password' : 'Show password'}>{visible ? <EyeOff size={17}/> : <Eye size={17}/>}</button></div><div className="strength-bars">{[1,2,3,4,5,6].map(n => <i key={n} className={strength.score >= n ? 'filled' : ''}/>)}</div><div className="strength-caption">Estimated strength <b className={strength.label.toLowerCase().replaceAll(' ', '-')}>{strength.label}</b></div><div className="password-advice"><Sparkles size={15}/><p>{strength.notes[0]}</p></div><div className="password-separator"/><button className="primary-button" disabled={!password || breach.state === 'checking'} onClick={checkBreach}>{breach.state === 'checking' ? <><span className="spinner-small"/> Checking securely…</> : <><ShieldCheck size={16}/> Check known breaches <ArrowRight size={16}/></>}</button><div className="notice"><LockKeyhole size={15}/><span>Only the first 5 characters of a SHA-1 hash are sent for lookup. Matching happens here in your browser.</span></div></div><div className="panel breach-panel"><div className="panel-head"><div><span className="panel-kicker">BREACH INTELLIGENCE</span><h2>Known password corpus</h2></div><span className="corpus-mark"><Shield size={15}/></span></div>{breach.state === 'idle' ? <div className="breach-empty"><div className="breach-graphic"><ShieldCheck size={34}/><span/></div><b>Check before you reuse</b><p>Compare against a public corpus of compromised passwords without sending the password itself.</p><div className="breach-stat"><span>PRIVACY MODEL</span><b>k-anonymity</b></div></div> : breach.state === 'checking' ? <div className="breach-empty"><span className="spinner-large"/><b>Checking hash range</b><p>Fetching a matching range and comparing the suffix locally.</p></div> : breach.state === 'error' ? <div className="breach-empty breach-error"><ShieldAlert size={31}/><b>Lookup unavailable</b><p>Try again in a moment. Your password was not sent.</p></div> : breach.count > 0 ? <div className="breach-empty breach-found"><ShieldAlert size={31}/><b>Found in known corpus</b><div className="breach-count">{breach.count.toLocaleString()}<small>observed occurrences</small></div><p>Do not use this password. Change it anywhere it has been reused.</p></div> : <div className="breach-empty breach-safe"><CheckCircle2 size={31}/><b>No match in this corpus</b><p>This does not guarantee the password is safe or undisclosed. Keep it unique and use MFA.</p></div>}</div></section></>}
        {view === 'intelligence' && <><section className="page-heading intel-heading"><div><div className="eyebrow"><Globe2 size={13}/> OFFICIAL INDIAN CYBER ADVISORIES</div><h1>India Threat Intelligence</h1><p>Recent public CERT-In advisories and vulnerability alerts, linked to their original source.</p></div><a className="official-link" href="https://www.cert-in.org.in/s2cMainServlet?pageid=PUBADVLIST" target="_blank" rel="noreferrer">CERT-In website <ExternalLink size={14}/></a></section><section className="intel-source"><span className="intel-source-icon"><ShieldCheck size={18}/></span><div><b>Indian Computer Emergency Response Team (CERT-In)</b><p>Public advisories from India’s national cyber incident response agency. Headline and date are sourced from CERT-In.</p></div><button className="intel-refresh" aria-label="Refresh advisories" disabled={intelligence.state === 'loading'} onClick={() => setIntelligenceRefresh(value => value + 1)}><RefreshCw size={16}/><span>{intelligence.state === 'loading' ? 'Updating…' : 'Refresh'}</span></button></section><section className="intel-feed" aria-live="polite">{intelligence.state === 'loading' ? <div className="intel-state"><span className="spinner-large"/><b>Loading public advisories</b><p>Fetching the latest listing from CERT-In.</p></div> : intelligence.state === 'error' ? <div className="intel-state"><ShieldAlert size={30}/><b>Advisories aren’t available right now</b><p>The CERT-In site or network may be temporarily unavailable. Try again or visit the official listing.</p><button className="primary-button intel-retry" onClick={() => setIntelligenceRefresh(value => value + 1)}><RefreshCw size={15}/> Try again</button></div> : <><div className="intel-feed-header"><div><span className="panel-kicker">LATEST PUBLIC ADVISORIES</span><h2>{intelligence.advisories.length} recent notices</h2></div><span className="intel-updated">UPDATED {intelligence.fetchedAt ? new Date(intelligence.fetchedAt).toLocaleString() : 'JUST NOW'}</span></div><div className="advisory-list">{intelligence.advisories.map(item => <a className="advisory-card" key={item.id} href={item.url} target="_blank" rel="noreferrer"><span className="advisory-icon"><Shield size={17}/></span><div className="advisory-main"><span className="advisory-id">{item.id}<span>·</span>{item.publishedDate || 'CERT-In advisory'}</span><b>{item.title}</b><small>Open official advisory <ExternalLink size={12}/></small></div><ArrowUpRight size={17} className="advisory-arrow"/></a>)}</div><p className="intel-disclaimer">These public cybersecurity notices are separate from the local personal-data scan. Their severity does not change the scan’s personal identifier ratings.</p></>}</section></>}
        {view === 'actions' && <><section className="page-heading"><div className="eyebrow"><ClipboardCheck size={13}/> YOUR NEXT STEPS</div><h1>A plan you can act on.</h1><p>Clear, practical recommendations based on your local checks. Nothing is saved to an account.</p></section><section className="action-summary"><div className="action-summary-icon"><Check size={20}/></div><div><span className="panel-kicker">PERSONAL SECURITY PLAN</span><h2>{actionItems.length ? `${actionItems.length} step${actionItems.length === 1 ? '' : 's'} to improve your privacy` : checksLookGood ? 'Your checks look good so far' : 'Your plan is ready when you are'}</h2><p>{actionItems.length ? 'Start with the highest impact changes. You are in control of every step.' : checksLookGood ? 'Your local checks found no supported patterns or known breach matches.' : 'Run a text scan or password check and we’ll tailor your recommendations.'}</p></div></section><section className="action-list">{actionItems.length ? actionItems.map((item, index) => { const Icon = item.icon; return <button className="action-item" key={item.title} onClick={() => changeView(item.view)}><span className="action-number">{String(index + 1).padStart(2, '0')}</span><span className={`action-item-icon ${item.tone}`}><Icon size={18}/></span><div><b>{item.title}</b><p>{item.detail}</p></div><ArrowDownRight size={17}/></button>; }) : <div className="action-item action-complete"><span className="action-number"><Check size={15}/></span><span className="action-item-icon mint"><CheckCircle2 size={18}/></span><div><b>{checksLookGood ? 'No further action needed' : 'Your checks are complete'}</b><p>{checksLookGood ? 'No supported text patterns or known password match were found.' : 'Keep using unique passwords and review sensitive text before sharing.'}</p></div><BadgeCheck size={18}/></div>}</section><section className="principles-strip"><div><LockKeyhole size={18}/><b>Private by default</b><span>Raw text and passwords stay in your browser.</span></div><div><BadgeCheck size={18}/><b>Honest by design</b><span>Checks show evidence, not guarantees.</span></div><div><Activity size={18}/><b>Action over anxiety</b><span>Every finding includes a practical next step.</span></div></section></>}
      </main>
      <footer className="app-footer"><span>© 2026 DATA DEFENDER</span><span><span className="footer-dot"/> BUILT FOR PRIVACY · POWERED BY YOU</span></footer>
    </div>
    {mobileOpen && <button className="mobile-scrim" onClick={() => setMobileOpen(false)} aria-label="Close menu"/>}
  </div>;
}

createRoot(document.getElementById('root')).render(<React.StrictMode><App/></React.StrictMode>);
