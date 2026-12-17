import { apiUrl } from './lib/api';
import { lazy, Suspense, useEffect, useMemo, useRef, useState } from 'react';
import {
  ArrowRight, Check, FileKey2, FileText, FolderClosed, KeyRound, LockKeyhole,
  Menu, RotateCcw, Shield, Terminal, Trash2, X,
} from 'lucide-react';

const EncryptionLabPage = lazy(() =>
  import('./pages/EncryptionLabPage').then((module) => ({ default: module.EncryptionLabPage })),
);

type Route = 'home' | 'project' | 'demo' | 'live';
type BackendStatus = 'checking' | 'connected' | 'offline';
type DemoFile = { name: string; content: string };
type HistoryEntry = { time: string; message: string };

const INITIAL_FILES: DemoFile[] = [
  { name: 'mission-brief.txt', content: 'QUANTUMVAULT SAMPLE / MISSION BRIEF\n\nThis workspace is a safe browser simulation.\nOpen a sample file, make a temporary edit, then save.\nCreate a sample note or remove a sample file.\n\nNo real vault is mounted in Demo Mode.\nChanges stay in this page and reset when it reloads.' },
  { name: 'field-notes.md', content: '# Field notes\n\nA sample document for exploring the demo.' },
  { name: 'recovery-key.txt', content: 'Illustrative placeholder. Never store a real recovery secret in a demo.' },
];
const initialHistory = (): HistoryEntry[] => [
  { time: 'NOW', message: 'Demo workspace opened · simulation only' },
];

function parseRoute(): Route {
  const segment = window.location.hash.replace(/^#\/?/, '').split('/')[0];
  return segment === 'project' || segment === 'demo' || segment === 'live' ? segment : 'home';
}

function DemoPage() {
  const [files, setFiles] = useState(INITIAL_FILES);
  const [selected, setSelected] = useState(INITIAL_FILES[0].name);
  const [draft, setDraft] = useState(INITIAL_FILES[0].content);
  const [newName, setNewName] = useState('');
  const [history, setHistory] = useState(initialHistory);
  const [notice, setNotice] = useState('');
  const activeFile = files.find((file) => file.name === selected);
  const timeFormatter = useMemo(
    () => new Intl.DateTimeFormat(undefined, { hour: '2-digit', minute: '2-digit', second: '2-digit' }),
    [],
  );
  const record = (message: string) => {
    setHistory((items) => [{ time: timeFormatter.format(new Date()), message }, ...items].slice(0, 8));
    setNotice(message);
  };
  const openFile = (file: DemoFile) => {
    setSelected(file.name);
    setDraft(file.content);
    record(`Read ${file.name} · simulation`);
  };
  const saveFile = () => {
    if (!activeFile) return;
    setFiles((items) => items.map((file) => file.name === selected ? { ...file, content: draft } : file));
    record(`Saved ${selected} · simulation`);
  };
  const createFile = () => {
    const name = newName.trim().replace(/[^a-zA-Z0-9._-]/g, '-');
    if (!name || files.some((file) => file.name === name)) {
      setNotice('Enter a unique file name.');
      return;
    }
    setFiles((items) => [...items, { name, content: '' }]);
    setSelected(name);
    setDraft('');
    setNewName('');
    record(`Created ${name} · simulation`);
  };
  const deleteFile = () => {
    if (!activeFile) return;
    const remaining = files.filter((file) => file.name !== selected);
    setFiles(remaining);
    setSelected(remaining[0]?.name ?? '');
    setDraft(remaining[0]?.content ?? '');
    record(`Deleted ${selected} · simulation`);
  };
  const reset = () => {
    setFiles(INITIAL_FILES);
    setSelected(INITIAL_FILES[0].name);
    setDraft(INITIAL_FILES[0].content);
    setHistory(initialHistory());
    setNotice('Demo reset to sample files.');
    setNewName('');
  };

  return (
    <section className="interior-page demo-page">
      <div className="page-heading demo-heading">
        <div><p className="eyebrow">DEMO MODE · BROWSER SIMULATION</p><h1>Explore the workspace.</h1>
          <p>Try the file workflow with sample content. These actions change browser state only; no cryptography runs in demo mode.</p></div>
        <a className="pill-button" href="#/live">Open live mode <span><ArrowRight size={17}/></span></a>
      </div>
      <div className="demo-shell demo-shell-large">
        <div className="demo-topbar">
          <div className="window-dots" aria-hidden="true"><i/><i/><i/></div>
          <div className="demo-title"><Terminal size={16}/> QUANTUMVAULT <span>/</span> DEMO WORKSPACE</div>
          <div className="mode-badge"><span/> SIMULATION</div>
        </div>
        <div className="demo-modebar">
          <div className="simulation-label"><span/> Demo simulation</div>
          <button className="text-button" onClick={reset}><RotateCcw size={14}/> Reset workspace</button>
        </div>
        <div className="status-strip">
          <span><i className="status-dot"/> VAULT <b>SIMULATED</b></span>
          <span><i className="status-dot"/> MOUNT <b>SIMULATED</b></span>
          <span><FileKey2 size={14}/> ENCRYPTION <b>SIMULATED</b></span>
        </div>
        <div className="workspace-grid">
          <aside className="file-pane">
            <div className="pane-label"><FolderClosed size={15}/> SAMPLE FILES <span>{files.length}</span></div>
            <div className="file-list" role="list" aria-label="Sample files">
              {files.map((file) => <button role="listitem" key={file.name} className={`file-row ${selected === file.name ? 'selected' : ''}`} onClick={() => openFile(file)}><FileText size={16}/><span>{file.name}</span><LockKeyhole size={13} className="file-lock"/></button>)}
            </div>
            <form className="create-file" onSubmit={(event) => { event.preventDefault(); createFile(); }}>
              <label htmlFor="new-file">Create sample file</label>
              <div><input id="new-file" value={newName} onChange={(event) => setNewName(event.target.value)} placeholder="notes.txt"/><button aria-label="Create file" type="submit"><ArrowRight size={16}/></button></div>
            </form>
            <div className="file-pane-note"><p className="eyebrow">LOCAL SAMPLE</p><p>Demo files stay in browser state. Nothing here is written to your vault.</p></div>
          </aside>
          <div className="editor-pane">
            <div className="editor-head"><div><span className="editor-path">/vault/</span><strong>{activeFile?.name ?? 'No file selected'}</strong></div><span className="simulated-tag">SIMULATED</span></div>
            <label className="sr-only" htmlFor="file-content">Sample file content</label>
            <textarea id="file-content" value={draft} onChange={(event) => setDraft(event.target.value)} disabled={!activeFile} spellCheck={false} aria-label="Edit selected sample file"/>
            <div className="editor-actions"><span>{new TextEncoder().encode(draft).length} bytes · local sample</span><div><button className="danger-button" disabled={!activeFile} onClick={deleteFile}><Trash2 size={15}/> Delete</button><button className="primary-button" disabled={!activeFile} onClick={saveFile}><Check size={15}/> Save changes</button></div></div>
          </div>
          <aside className="history-pane"><div className="pane-label"><Terminal size={15}/> OPERATION HISTORY</div><ol className="history-list">{history.map((entry, index) => <li key={`${entry.time}-${index}`}><time>{entry.time}</time><span>{entry.message}</span></li>)}</ol><div className="history-hint">Activity updates as you use the workspace.</div><div className="history-guide"><p className="eyebrow">TRY THE WORKSPACE</p><ol><li>Open a sample file</li><li>Edit it and save</li><li>Create or delete a sample</li></ol><p>Demo actions change browser state only.</p></div></aside>
        </div>
        <div className="demo-footer"><span>{notice || 'Choose a sample file to begin.'}</span><span>State resets when this page reloads</span></div>
      </div>
    </section>
  );
}

function HomePage() {
  const playBackgroundVideo = useState(() => !window.matchMedia('(prefers-reduced-motion: reduce)').matches)[0];
  return (
    <div className="home-page">
      <section className="hero-section" aria-labelledby="hero-title">
        {playBackgroundVideo && <video className="hero-video" autoPlay muted loop playsInline preload="auto" aria-hidden="true"><source src={`${import.meta.env.BASE_URL}quantumvault-coins.mp4`} type="video/mp4"/></video>}
        <div className="hero-shade" aria-hidden="true"/>
        <div className="hero-content">
          <p className="eyebrow hero-eyebrow"><span/> RUST · LINUX · FUSE</p>
          <h1 id="hero-title">QUANTUM<br/>VAULT.</h1>
          <p className="hero-tagline">Securing Today’s Data<br/>for Tomorrow’s Threats.</p>
          <p className="hero-description">An educational encrypted filesystem prototype for authenticated local storage.</p>
          <div className="hero-actions">
            <a className="pill-button" href="#/demo">Explore demo <span><ArrowRight size={18}/></span></a>
            <a className="pill-button pill-button-outline" href="#/live">Enter live mode <span><ArrowRight size={18}/></span></a>
          </div>
          <a className="hero-project-link" href="#/project">Explore the project <ArrowRight size={15}/></a>
        </div>
        <div className="hero-video-note">COIN VIDEO IS DECORATIVE · QUANTUMVAULT IS AN ENCRYPTED FILESYSTEM</div>
      </section>
      <section className="home-summary">
        <div className="content-width summary-inner">
          <p className="eyebrow">PROJECT SNAPSHOT</p>
          <div className="summary-row"><span>Linux FUSE prototype</span><span>AES-256-GCM</span><span>Argon2id + HKDF-SHA-256</span><span>FUSE acceptance passed on Kali</span></div>
          <a className="text-link" href="#/project">Project details <ArrowRight size={15}/></a>
        </div>
      </section>
      <section className="home-process" aria-labelledby="process-title">
        <div className="content-width">
          <div className="process-heading">
            <p className="eyebrow">THE FILE LIFECYCLE</p>
            <h2 id="process-title">Protection follows the file.</h2>
            <p>QuantumVault combines password-based key derivation, authenticated encryption, and a Linux filesystem interface.</p>
          </div>
          <div className="process-steps">
            <article>
              <span className="step-number">01</span><KeyRound aria-hidden="true"/>
              <h3>Derive keys</h3>
              <p>Argon2id and HKDF-SHA-256 derive the key material used by the vault.</p>
            </article>
            <article>
              <span className="step-number">02</span><LockKeyhole aria-hidden="true"/>
              <h3>Encrypt file data</h3>
              <p>AES-256-GCM encrypts file chunks and authenticates them when read.</p>
            </article>
            <article>
              <span className="step-number">03</span><FolderClosed aria-hidden="true"/>
              <h3>Access through FUSE</h3>
              <p>The Rust adapter presents the vault as a mounted filesystem on Linux.</p>
            </article>
          </div>
        </div>
      </section>
      <section className="home-film" aria-labelledby="film-title">
        <div className="content-width film-layout">
          <div className="film-copy">
            <p className="eyebrow">VISUAL REFERENCE · PORTALS</p>
            <h2 id="film-title">Digital systems, in motion.</h2>
            <p>The supplied Portals clip is included as visual reference. It is not a recording or demonstration of QuantumVault.</p>
            <a className="text-link" href="#/project">Explore the implementation <ArrowRight size={15}/></a>
          </div>
          <div className="film-frame">
            <video className="film-video" autoPlay muted loop playsInline preload="metadata" aria-label="Supplied Portals DeFi visual reference video">
              <source src={`${import.meta.env.BASE_URL}quantumvault-video-reference.mp4`} type="video/mp4"/>
              Your browser does not support the video element.
            </video>
          </div>
        </div>
      </section>
      <section className="home-next" aria-labelledby="next-title">
        <div className="content-width next-inner">
          <div><p className="eyebrow">EXPLORE QUANTUMVAULT</p><h2 id="next-title">See the prototype in action.</h2></div>
          <div className="next-actions">
            <a className="pill-button" href="#/demo">Open the demo <span><ArrowRight size={18}/></span></a>
            <a className="text-link" href="#/live">Enter live mode <ArrowRight size={15}/></a>
          </div>
        </div>
      </section>
    </div>
  );
}

function ProjectPage() {
  return (
    <section className="interior-page project-page">
      <div className="page-heading"><div><p className="eyebrow">PROJECT OVERVIEW</p><h1>Encrypted storage, built in Rust.</h1><p>QuantumVault is an educational Linux FUSE filesystem prototype. The website presents project facts and launches the separate local lab; it does not control a mounted vault.</p></div><a className="pill-button" href="#/live">Open live mode <span><ArrowRight size={17}/></span></a></div>
      <div className="project-feature-grid">
        <article><LockKeyhole/><p className="eyebrow">01 · FILE DATA</p><h2>Authenticated encryption</h2><p>AES-256-GCM encrypts file chunks. FUSE reads authenticate the encrypted content before returning plaintext.</p></article>
        <article><KeyRound/><p className="eyebrow">02 · KEY HIERARCHY</p><h2>Per-file DEKs</h2><p>Each file has a distinct data-encryption key wrapped for storage in the vault.</p></article>
        <article><RotateCcw/><p className="eyebrow">03 · NONCE STATE</p><h2>Persistent allocation</h2><p>Nonce ranges are reserved durably before use, avoiding reuse under the same file key.</p></article>
        <article><FolderClosed/><p className="eyebrow">04 · DIRECTORY DATA</p><h2>Encrypted metadata</h2><p>File names and parent relationships are stored in an authenticated encrypted manifest.</p></article>
      </div>
      <div className="project-limits">
        <div><p className="eyebrow">IMPLEMENTATION STATUS</p><h2>Prototype, not production-certified.</h2></div>
        <div><p>Fresh Linux mount and remount acceptance passed in Kali on December 17, 2026. This educational prototype has not received an independent professional security audit or certification.</p><p>New vaults use ML-KEM-768 for DEK-wrapping key establishment and ML-DSA-65 signatures for encrypted file records. Legacy migration limits remain; nonce-state checksums detect accidental corruption but do not prevent a malicious backing-store writer from recomputing them.</p></div>
      </div>
    </section>
  );
}

function LivePage() {
  return (
    <section className="interior-page live-page">
      <div className="page-heading live-page-heading">
        <div><p className="eyebrow">LIVE MODE · LOCAL RUST API</p><h1>QuantumVault lab.</h1><p>Use the running local Rust service to encrypt a file and verify a decrypt round trip.</p></div>
        <span className="live-scope"><span/> API SCOPE: ENCRYPT / DECRYPT</span>
      </div>
      <div className="live-scope-note"><Shield size={17}/><p>This page reports the local encryption service and runs its real file-encryption endpoints. It does not mount or control the FUSE filesystem. Use sample, non-sensitive files; the local lab temporarily stores plaintext for round-trip verification.</p></div>
      <div className="live-panel"><Suspense fallback={<p className="live-loading">Loading the local Rust lab interface…</p>}><EncryptionLabPage/></Suspense></div>
    </section>
  );
}

export function App() {
  const [route, setRoute] = useState<Route>(parseRoute);
  const [menuOpen, setMenuOpen] = useState(false);
  const [backendStatus, setBackendStatus] = useState<BackendStatus>('checking');
  const appRef = useRef<HTMLElement | null>(null);

  useEffect(() => {
    let active = true;
    const checkBackend = async () => {
      const controller = new AbortController();
      const timeout = window.setTimeout(() => controller.abort(), 2500);
      try {
        const response = await fetch(apiUrl('/api/health'), { cache: 'no-store', signal: controller.signal });
        if (!response.ok) throw new Error('Health endpoint unavailable');
        const health = (await response.json()) as { ok?: boolean; engine?: string };
        if (active) {
          setBackendStatus(health.ok === true && health.engine === 'quantumvault-rust' ? 'connected' : 'offline');
        }
      } catch {
        if (active) setBackendStatus('offline');
      } finally {
        window.clearTimeout(timeout);
      }
    };

    void checkBackend();
    const interval = window.setInterval(() => void checkBackend(), 5000);
    return () => {
      active = false;
      window.clearInterval(interval);
    };
  }, []);

  useEffect(() => {
    const updateRoute = () => setRoute(parseRoute());
    window.addEventListener('hashchange', updateRoute);
    return () => window.removeEventListener('hashchange', updateRoute);
  }, []);

  useEffect(() => {
    window.scrollTo({ top: 0, behavior: 'instant' });
    setMenuOpen(false);
  }, [route]);

  useEffect(() => {
    const app = appRef.current;
    if (!app || route === 'home' || window.matchMedia('(prefers-reduced-motion: reduce)').matches) return;

    const updateGridFocus = (event: PointerEvent) => {
      if (event.pointerType === 'touch') return;
      app.style.setProperty('--cursor-x', `${event.clientX}px`);
      app.style.setProperty('--cursor-y', `${event.clientY}px`);
    };
    const resetGridFocus = () => {
      app.style.setProperty('--cursor-x', '-1000px');
      app.style.setProperty('--cursor-y', '-1000px');
    };

    app.addEventListener('pointermove', updateGridFocus, { passive: true });
    app.addEventListener('pointerleave', resetGridFocus);
    return () => {
      app.removeEventListener('pointermove', updateGridFocus);
      app.removeEventListener('pointerleave', resetGridFocus);
    };
  }, [route]);

  const navigate = (next: Route) => {
    setMenuOpen(false);
    if (route === next) window.scrollTo({ top: 0, behavior: 'smooth' });
    else window.location.hash = `/${next}`;
  };

  return (
    <main ref={appRef} className={`app app-${route} ${route === 'home' ? '' : 'app-grid-interactive'}`}>
      <header className={`navbar ${route === 'home' ? 'navbar-home' : ''}`}>
        <div className="navbar-inner">
          <a className="brand" href="#/home" onClick={(event) => { event.preventDefault(); navigate('home'); }} aria-label="QuantumVault home"><img className="brand-image" src={`${import.meta.env.BASE_URL}quantumvault-logo.png`} alt=""/><span>QuantumVault</span></a>
          <div className={`backend-indicator backend-${backendStatus}`} role="status" aria-live="polite">
            <span className="backend-light" aria-hidden="true"/>
            <span>{backendStatus === 'connected' ? 'Lab API connected' : backendStatus === 'offline' ? 'Frontend Demo (Lab API offline)' : 'Checking lab API'}</span>
          </div>
          <button className="mobile-menu-button" aria-label={menuOpen ? 'Close navigation' : 'Open navigation'} aria-expanded={menuOpen} onClick={() => setMenuOpen(!menuOpen)}>{menuOpen ? <X/> : <Menu/>}</button>
          <nav className={menuOpen ? 'site-nav open' : 'site-nav'} aria-label="Main navigation">
            <a href="#/home" onClick={(event) => { event.preventDefault(); navigate('home'); }}>Home</a>
            <a href="#/project" onClick={(event) => { event.preventDefault(); navigate('project'); }}>Project</a>
            <a href="#/demo" onClick={(event) => { event.preventDefault(); navigate('demo'); }}>Demo mode</a>
            <a href="#/live" onClick={(event) => { event.preventDefault(); navigate('live'); }}>Live mode</a>
            <a className="nav-cta" href="#/live" onClick={(event) => { event.preventDefault(); navigate('live'); }}>Open live mode <ArrowRight size={15}/></a>
          </nav>
        </div>
      </header>
      <div key={route} className="route-content">
        {route === 'home' && <HomePage/>}
        {route === 'project' && <ProjectPage/>}
        {route === 'demo' && <DemoPage/>}
        {route === 'live' && <LivePage/>}
      </div>
      {route !== 'home' && <footer className="site-footer content-width"><a className="brand" href="#/home" onClick={(event) => { event.preventDefault(); navigate('home'); }}><img className="brand-image" src={`${import.meta.env.BASE_URL}quantumvault-logo.png`} alt=""/><span>QuantumVault</span></a><span>FRONTEND DEMONSTRATION · EDUCATIONAL SECURITY ENGINEERING PROTOTYPE</span><a href="#/home" onClick={(event) => { event.preventDefault(); navigate('home'); }}>Back home ↑</a></footer>}
    </main>
  );
}

export default App;
