import { apiUrl } from '../lib/api';
import React, { useEffect, useRef, useState } from 'react';
import {
  ArrowRight,
  AlertTriangle,
  Check,
  Download,
  FileLock2,
  Info,
  Lock,
  RefreshCw,
  ShieldCheck,
  Trash2,
  Unlock,
  UploadCloud,
} from 'lucide-react';
import { Badge } from '../components/Badge';
import { Reveal } from '../components/Reveal';

interface EncryptResponse {
  session_id: string;
  filename: string;
  original_size: number;
  encrypted_size: number;
  algorithm: string;
  chunk_size: number;
  chunk_count: number;
  dek_key_id: string;
  vault_id: string;
  file_id: string;
  nonce_allocation: string;
}

interface DecryptResponse {
  session_id: string;
  filename: string;
  original_size: number;
  recovered_size: number;
  authenticated_chunks: number;
  round_trip_match: boolean;
  decryption_status: string;
}

interface BackendHealth {
  mlkem768: boolean;
  mldsa65: boolean;
  mountedVault: boolean;
  fuseWritesEnabled: boolean;
}

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null;

const isEncryptResponse = (value: unknown): value is EncryptResponse => {
  if (!isRecord(value)) return false;
  return typeof value.session_id === 'string'
    && typeof value.filename === 'string'
    && Number.isSafeInteger(value.original_size)
    && Number.isSafeInteger(value.encrypted_size)
    && value.algorithm === 'AES-256-GCM'
    && Number.isSafeInteger(value.chunk_size)
    && Number.isSafeInteger(value.chunk_count)
    && typeof value.dek_key_id === 'string'
    && typeof value.vault_id === 'string'
    && typeof value.file_id === 'string'
    && typeof value.nonce_allocation === 'string';
};

const isDecryptResponse = (value: unknown): value is DecryptResponse => {
  if (!isRecord(value)) return false;
  return typeof value.session_id === 'string'
    && typeof value.filename === 'string'
    && Number.isSafeInteger(value.original_size)
    && Number.isSafeInteger(value.recovered_size)
    && Number.isSafeInteger(value.authenticated_chunks)
    && typeof value.round_trip_match === 'boolean'
    && typeof value.decryption_status === 'string';
};

const readApiError = async (response: Response, fallback: string) => {
  try {
    const payload: unknown = await response.json();
    if (isRecord(payload) && typeof payload.error === 'string') return payload.error;
  } catch {
    // Use the fallback when the server response is not a JSON error object.
  }
  return fallback;
};

export const EncryptionLabPage: React.FC = () => {
  const [backendOnline, setBackendOnline] = useState<boolean | null>(null);
  const [backendHealth, setBackendHealth] = useState<BackendHealth | null>(null);
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [encrypting, setEncrypting] = useState(false);
  const [decrypting, setDecrypting] = useState(false);
  const [cleaning, setCleaning] = useState(false);
  const [downloading, setDownloading] = useState<'qvlt' | 'recovered' | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [successMsg, setSuccessMsg] = useState<string | null>(null);
  const [encResult, setEncResult] = useState<EncryptResponse | null>(null);
  const [decResult, setDecResult] = useState<DecryptResponse | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const cleanedSessionsRef = useRef(new Set<string>());
  const verificationStep = !encResult
    ? 'pending'
    : !decResult
      ? 'current'
      : decResult.round_trip_match
        ? 'complete'
        : 'error';

  const checkHealth = async () => {
    try {
      const res = await fetch(apiUrl('/api/health'), { cache: 'no-store' });
      if (!res.ok) {
        setBackendOnline(false);
        return;
      }
      const data: unknown = await res.json();
      const record = isRecord(data) ? data : {};
      const pqc = isRecord(record.pqc) ? record.pqc : {};
      const online = record.ok === true && record.engine === 'quantumvault-rust';
      setBackendOnline(online);
      setBackendHealth({
        mlkem768: pqc.mlkem768 === true,
        mldsa65: pqc.mldsa65 === true,
        mountedVault: record.mounted_vault === true,
        fuseWritesEnabled: record.fuse_writes === 'enabled',
      });
    } catch {
      setBackendOnline(false);
      setBackendHealth(null);
    }
  };

  useEffect(() => {
    void checkHealth();
    const interval = window.setInterval(() => void checkHealth(), 5000);
    return () => window.clearInterval(interval);
  }, []);

  useEffect(() => {
    const sessionId = encResult?.session_id;
    if (!sessionId) return;
    const endpoint = apiUrl(`/api/cleanup?session=${encodeURIComponent(sessionId)}`);
    const cleanupOnPageHide = () => {
      if (cleanedSessionsRef.current.has(sessionId)) return;
      const queued = navigator.sendBeacon(endpoint, new Blob([], { type: 'text/plain' }));
      if (queued) cleanedSessionsRef.current.add(sessionId);
    };
    window.addEventListener('pagehide', cleanupOnPageHide);
    return () => {
      window.removeEventListener('pagehide', cleanupOnPageHide);
      if (cleanedSessionsRef.current.has(sessionId)) return;
      void fetch(endpoint, { method: 'POST', keepalive: true })
        .then((response) => {
          if (response.ok) cleanedSessionsRef.current.add(sessionId);
        })
        .catch(() => undefined);
    };
  }, [encResult?.session_id]);

  const handleFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0] ?? null;
    setSelectedFile(file);
    setErrorMsg(null);
    setSuccessMsg(null);
    setDecResult(null);
    if (encResult) setEncResult(null);
  };

  const handleEncrypt = async () => {
    if (!selectedFile) return;
    if (selectedFile.size > 16 * 1024 * 1024) {
      setErrorMsg('Files must be 16 MiB or smaller for this local lab.');
      setSuccessMsg(null);
      return;
    }
    setEncrypting(true);
    setErrorMsg(null);
    setSuccessMsg(null);
    setDecResult(null);

    try {
      const bytes = await selectedFile.arrayBuffer();
      const res = await fetch(apiUrl('/api/encrypt'), {
        method: 'POST',
        headers: {
          'Content-Type': 'application/octet-stream',
          'X-Filename': selectedFile.name,
        },
        body: bytes,
      });

      if (!res.ok) {
        throw new Error(await readApiError(res, `Encryption failed (${res.status}).`));
      }
      const payload: unknown = await res.json();
      if (!isEncryptResponse(payload)) {
        if (isRecord(payload) && typeof payload.session_id === 'string') {
          const session = encodeURIComponent(payload.session_id);
          void fetch(apiUrl(`/api/cleanup?session=${session}`), { method: 'POST', keepalive: true }).catch(() => undefined);
        }
        throw new Error('The Rust API returned an incomplete encryption response.');
      }
      setEncResult(payload);
      setBackendOnline(true);
      setSuccessMsg(`Encrypted ${payload.filename} with ${payload.algorithm}.`);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Encryption request failed');
      void checkHealth();
    } finally {
      setEncrypting(false);
    }
  };

  const handleDecrypt = async () => {
    if (!encResult) return;
    setDecrypting(true);
    setErrorMsg(null);
    setSuccessMsg(null);

    try {
      const res = await fetch(
        apiUrl(`/api/decrypt?session=${encodeURIComponent(encResult.session_id)}`),
        { method: 'POST' }
      );
      if (!res.ok) {
        throw new Error(await readApiError(res, `Decryption failed (${res.status}).`));
      }
      const payload: unknown = await res.json();
      if (!isDecryptResponse(payload)) {
        throw new Error('The Rust API returned an incomplete decryption response.');
      }
      if (payload.session_id !== encResult.session_id) {
        throw new Error('The Rust API returned a result for a different lab session.');
      }
      setDecResult(payload);
      if (payload.round_trip_match) {
        setSuccessMsg(`Decrypted ${payload.filename}; the recovered bytes match the original.`);
      } else {
        setErrorMsg('Decryption completed, but byte-for-byte verification did not match.');
      }
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Decryption request failed');
      void checkHealth();
    } finally {
      setDecrypting(false);
    }
  };

  const handleDownload = async (kind: 'qvlt' | 'recovered') => {
    if (!encResult || (kind === 'recovered' && !decResult?.round_trip_match)) return;
    setDownloading(kind);
    setErrorMsg(null);
    setSuccessMsg(null);
    const endpoint = kind === 'qvlt'
      ? apiUrl(`/api/download/qvlt?session=${encodeURIComponent(encResult.session_id)}`)
      : apiUrl(`/api/download/recovered?session=${encodeURIComponent(encResult.session_id)}`);
    try {
      const response = await fetch(endpoint);
      if (!response.ok) {
        throw new Error(await readApiError(response, `Download failed (${response.status}).`));
      }
      const blob = await response.blob();
      const disposition = response.headers.get('Content-Disposition') ?? '';
      const serverFilename = disposition.match(/filename="?([^";]+)"?/i)?.[1];
      const fallbackFilename = kind === 'qvlt'
        ? `${encResult.filename.replace(/\.[^.]+$/, '')}.qvlt`
        : `recovered_${encResult.filename}`;
      const filename = (serverFilename || fallbackFilename).replace(/[\\/]/g, '_');
      const objectUrl = URL.createObjectURL(blob);
      const anchor = document.createElement('a');
      anchor.href = objectUrl;
      anchor.download = filename;
      document.body.append(anchor);
      anchor.click();
      anchor.remove();
      window.setTimeout(() => URL.revokeObjectURL(objectUrl), 1000);
      setSuccessMsg(`Downloaded ${filename}.`);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Download request failed');
      void checkHealth();
    } finally {
      setDownloading(null);
    }
  };

  const handleCleanup = async () => {
    setCleaning(true);
    setErrorMsg(null);
    setSuccessMsg(null);
    const sessionId = encResult?.session_id;
    try {
      if (sessionId) {
        const response = await fetch(apiUrl(`/api/cleanup?session=${encodeURIComponent(sessionId)}`), {
          method: 'POST',
        });
        if (!response.ok) {
          throw new Error(await readApiError(response, `Session cleanup failed (${response.status}).`));
        }
        const result: unknown = await response.json();
        if (!isRecord(result) || result.cleaned !== true) {
          throw new Error('The Rust API did not confirm session cleanup.');
        }
        cleanedSessionsRef.current.add(sessionId);
      }
      setEncResult(null);
      setDecResult(null);
      setSelectedFile(null);
      if (fileInputRef.current) fileInputRef.current.value = '';
      setSuccessMsg(sessionId ? 'Lab session cleaned up; temporary files and in-memory key were dropped.' : 'Lab reset.');
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Session cleanup failed');
    } finally {
      setCleaning(false);
    }
  };

  return (
    <div className="space-y-10">
      {/* Header & Local Demo Notice */}
      <Reveal>
        <section className="border-b border-[#E5E5DF] pb-6">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
            <div className="font-mono text-xs uppercase tracking-[0.14em] text-[#777872]">
                LIVE RUST API
              </div>
              <h1 className="mt-2 text-3xl font-semibold tracking-tight text-[#171717] sm:text-4xl">
                Interactive Rust `.qvlt` Encryption &amp; Recovery Lab
              </h1>
            </div>

            <div className="flex items-center gap-2">
              {backendOnline === true && <Badge variant="implemented">Rust Engine Online</Badge>}
              {backendOnline === false && <Badge variant="critical">Rust Engine Offline</Badge>}
              {backendOnline === null && <Badge variant="demo">Checking Engine…</Badge>}
              {backendOnline === true && <>
                <Badge variant={backendHealth?.mlkem768 ? 'implemented' : 'critical'}>ML-KEM-768 {backendHealth?.mlkem768 ? 'available' : 'unavailable'}</Badge>
                <Badge variant={backendHealth?.mldsa65 ? 'implemented' : 'critical'}>ML-DSA-65 {backendHealth?.mldsa65 ? 'available' : 'unavailable'}</Badge>
                <Badge variant={backendHealth?.mountedVault ? 'implemented' : 'demo'}>{backendHealth?.mountedVault ? 'Vault mounted' : 'Vault not mounted'}</Badge>
                <Badge variant={backendHealth?.fuseWritesEnabled ? 'implemented' : 'demo'}>Lab FUSE writes {backendHealth?.fuseWritesEnabled ? 'enabled' : 'disabled'}</Badge>
              </>}
              <button
                type="button"
                onClick={() => void checkHealth()}
                className="inline-flex items-center gap-2 rounded-sm border border-[#E5E5DF] bg-[#FFFFFF] px-3.5 py-2 text-sm text-[#555650] hover:border-[#171717] hover:text-[#171717]"
              >
                <RefreshCw className="h-3 w-3" />
                Refresh
              </button>
            </div>
          </div>

          <div className="mt-5 flex items-start gap-3 border-l-2 border-[#A58A5A] bg-[#FFFFFF] px-5 py-4 text-sm leading-relaxed text-[#555650] sm:text-base">
            <Info className="mt-1 h-5 w-5 shrink-0 text-[#A58A5A]" />
            <div>
              <span className="font-semibold text-[#171717]">Local Demonstration Only:</span> This
              lab invokes QuantumVault’s real Rust <code>file_crypto::encrypt_file</code>,{' '}
              <code>file_crypto::decrypt_file</code>, <code>DataEncryptionKey</code>, and persistent{' '}
              <code>.qvnc</code> <code>NonceAllocator</code> via a local server. The DEK stays in
                server memory for the session and is never sent to the browser. The uploaded original
                is temporarily stored by the local service for byte-for-byte verification; do not
                select sensitive files. This standalone lab
                does not exercise the encrypted FUSE mount, which is implemented separately and
                is separate from this lab. The API health indicators report liboqs algorithm availability and whether a QuantumVault FUSE mount is visible to the backend process; the lab operations themselves use AES-256-GCM only.
            </div>
          </div>
        </section>
      </Reveal>

      <div className="lab-workflow" aria-label="Two-step encryption and verification workflow">
        <div className={`lab-workflow-step ${encResult ? 'complete' : 'current'}`}>
          <span className="lab-workflow-number">01</span>
          <span className="lab-workflow-copy"><strong>Encrypt a file</strong><small>{encResult ? 'Encryption complete' : encrypting ? 'Encrypting with Rust…' : 'Choose a .txt file to begin'}</small></span>
        </div>
        <span className={`lab-workflow-line ${encResult ? 'complete' : ''}`} aria-hidden="true"/>
        <div className={`lab-workflow-step ${verificationStep}`}>
          <span className="lab-workflow-number">02</span>
          <span className="lab-workflow-copy"><strong>Decrypt &amp; verify</strong><small>{!encResult ? 'Available after encryption' : decResult?.round_trip_match ? 'Authenticated · bytes match' : decResult ? 'Verification mismatch' : decrypting ? 'Verifying with Rust…' : 'Decrypt and compare recovered bytes'}</small></span>
        </div>
      </div>

      {/* Step 1: Upload & Encrypt */}
      <Reveal delayMs={60}>
        <section className="encrypt-panel">
          <div className="encrypt-panel-heading">
            <span className="encrypt-step-number">01</span>
            <div>
              <p className="encrypt-overline">STEP 01 · ENCRYPT</p>
              <h2>Choose a text file.</h2>
              <p>Turn a plaintext `.txt` file into an authenticated `.qvlt` file.</p>
            </div>
            <span className="encrypt-format">.TXT <ArrowRight className="h-4 w-4"/> .QVLT</span>
          </div>

          <div className="encrypt-layout">
            <label className="encrypt-file-select">
              <input ref={fileInputRef} type="file" accept=".txt,text/plain" className="sr-only" onChange={handleFileChange} />
              <span className="encrypt-upload-icon"><UploadCloud className="h-7 w-7"/></span>
              <span className="encrypt-file-copy">
                <strong>{selectedFile ? selectedFile.name : 'Choose a .txt file'}</strong>
                <span>{selectedFile
                  ? `${selectedFile.size.toLocaleString()} bytes selected`
                  : 'Select a non-sensitive plaintext file from your computer.'}</span>
              </span>
              <span className="encrypt-browse">Browse files <ArrowRight className="h-4 w-4"/></span>
            </label>

            <div className="encrypt-profile">
              <p>ENCRYPTION PROFILE</p>
              <strong>AES-256-GCM</strong>
              <span>Authenticated encryption</span>
              <i>File limit: 16 MiB</i>
            </div>
          </div>

          <div className="encrypt-submit-row">
            <p>The local Rust service processes the selected file when you start encryption.</p>
            <button
              type="button"
              disabled={!selectedFile || encrypting || cleaning || backendOnline !== true}
              onClick={() => void handleEncrypt()}
              className="encrypt-submit-button"
            >
              <Lock className="h-5 w-5" />
              <span>{encrypting ? 'Encrypting in Rust…' : backendOnline === true ? 'Encrypt file' : 'Rust API offline'}</span>
              <span className="encrypt-output-tag">.QVLT</span>
            </button>
          </div>

          {successMsg && (
            <div role="status" className="mt-5 flex items-center gap-3 rounded-sm border border-[#D5DFD0] bg-[#F3F7F1] px-5 py-4 text-base text-[#2F4F2F]">
              <Check className="h-5 w-5 shrink-0" />
              <span>{successMsg}</span>
            </div>
          )}
          {errorMsg && (
            <div role="alert" className="mt-5 flex items-center gap-3 rounded-sm border border-[#E5C9C9] bg-[#FAF2F2] px-5 py-4 text-base text-[#8B2E2E]">
              <AlertTriangle className="h-4 w-4 shrink-0" />
              <span>{errorMsg}</span>
            </div>
          )}
        </section>
      </Reveal>

      {/* Step 2: Real Encryption Output & Download .qvlt */}
      {encResult && (
        <Reveal delayMs={40}>
          <section className="rounded-sm border border-[#171717] bg-[#FFFFFF] p-6">
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#EAEAE5] pb-4">
              <div>
                <div className="font-mono text-xs uppercase tracking-[0.12em] text-[#A58A5A]">
                  STEP 02 · DOWNLOAD OR VERIFY
                </div>
                <h3 className="mt-1 text-base font-semibold text-[#171717]">
                  Real AES-256-GCM Encryption Complete
                </h3>
              </div>

              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  disabled={downloading !== null || cleaning}
                  onClick={() => void handleDownload('qvlt')}
                  className="inline-flex items-center gap-1.5 rounded-sm border border-[#171717] bg-[#FFFFFF] px-3.5 py-2 text-sm font-medium text-[#171717] transition hover:bg-[#F8F8F5] disabled:opacity-50"
                >
                  <Download className="h-3.5 w-3.5" />
                  {downloading === 'qvlt' ? 'Preparing .qvlt…' : 'Download .qvlt'}
                </button>
                <button
                  type="button"
                  disabled={decrypting || cleaning || downloading !== null}
                  onClick={() => void handleDecrypt()}
                  className="inline-flex items-center gap-1.5 rounded-sm border border-[#171717] bg-[#171717] px-4 py-2 text-sm font-medium text-white transition hover:bg-[#333333] disabled:opacity-50"
                >
                  <Unlock className="h-3.5 w-3.5" />
                  <span>{decrypting ? 'Decrypting…' : 'Decrypt & Verify'}</span>
                </button>
                <button
                  type="button"
                  disabled={cleaning || encrypting || decrypting || downloading !== null}
                  onClick={() => void handleCleanup()}
                  className="inline-flex items-center gap-2 rounded-sm border border-[#E5E5DF] bg-[#FFFFFF] px-3.5 py-2 text-sm text-[#777872] hover:border-[#8B2E2E] hover:text-[#8B2E2E] disabled:opacity-50"
                  title="Clean up session temporary files and drop the in-memory DEK"
                >
                  <Trash2 className="h-3.5 w-3.5" />
                  {cleaning ? 'Cleaning…' : 'Reset & clean up'}
                </button>
              </div>
            </div>

            <dl className="mt-5 grid gap-4 text-xs sm:grid-cols-2 lg:grid-cols-4">
              <div className="border border-[#E5E5DF] bg-[#F8F8F5] p-3.5">
                <dt className="font-mono text-[10px] uppercase text-[#777872]">Filename</dt>
                <dd className="mt-1 font-mono font-semibold text-[#171717]">
                  {encResult.filename}
                </dd>
              </div>
              <div className="border border-[#E5E5DF] bg-[#F8F8F5] p-3.5">
                <dt className="font-mono text-[10px] uppercase text-[#777872]">Original Size</dt>
                <dd className="mt-1 font-mono font-semibold text-[#171717]">
                  {encResult.original_size.toLocaleString()} bytes
                </dd>
              </div>
              <div className="border border-[#E5E5DF] bg-[#F8F8F5] p-3.5">
                <dt className="font-mono text-[10px] uppercase text-[#777872]">
                  Encrypted (.qvlt) Size
                </dt>
                <dd className="mt-1 font-mono font-semibold text-[#171717]">
                  {encResult.encrypted_size.toLocaleString()} bytes
                </dd>
              </div>
              <div className="border border-[#E5E5DF] bg-[#F8F8F5] p-3.5">
                <dt className="font-mono text-[10px] uppercase text-[#777872]">Algorithm</dt>
                <dd className="mt-1 font-mono text-[#171717]">{encResult.algorithm}</dd>
              </div>
              <div className="border border-[#E5E5DF] bg-[#F8F8F5] p-3.5">
                <dt className="font-mono text-[10px] uppercase text-[#777872]">Chunk Size</dt>
                <dd className="mt-1 font-mono text-[#171717]">
                  {encResult.chunk_size.toLocaleString()} bytes
                </dd>
              </div>
              <div className="border border-[#E5E5DF] bg-[#F8F8F5] p-3.5">
                <dt className="font-mono text-[10px] uppercase text-[#777872]">Chunk Count</dt>
                <dd className="mt-1 font-mono font-semibold text-[#A58A5A]">
                  {encResult.chunk_count}
                </dd>
              </div>
              <div className="border border-[#E5E5DF] bg-[#F8F8F5] p-3.5 lg:col-span-2">
                <dt className="font-mono text-[10px] uppercase text-[#777872]">
                  DEK Key ID (Non-Secret SHA-256 Fingerprint — Actual DEK Redacted)
                </dt>
                <dd className="mt-1 break-all font-mono text-[#171717]">
                  {encResult.dek_key_id}
                </dd>
              </div>
            </dl>

            <div className="mt-4 flex flex-wrap items-center justify-between gap-2 border-t border-[#EAEAE5] pt-3 text-xs text-[#555650]">
              <div className="flex items-center gap-2">
                <FileLock2 className="h-3.5 w-3.5 text-[#A58A5A]" />
                <span>Nonce Allocation:</span>
                <code className="text-[#171717]">{encResult.nonce_allocation}</code>
              </div>
              <span className="font-mono text-[11px] text-[#777872]">
                Actual DEK: [REDACTED • Held in server memory]
              </span>
            </div>
          </section>
        </Reveal>
      )}

      {/* Step 3: Decryption Verification & Download Recovered .txt */}
      {decResult && (
        <Reveal delayMs={40}>
          <section className="rounded-sm border border-[#D5DFD0] bg-[#FFFFFF] p-6">
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#EAEAE5] pb-4">
              <div className="flex items-center gap-2.5">
                <ShieldCheck className="h-5 w-5 text-[#2F4F2F]" />
                <div>
                  <div className="font-mono text-xs uppercase tracking-[0.12em] text-[#2F4F2F]">
                    STEP 02 RESULT · BYTE-FOR-BYTE VERIFICATION
                  </div>
                  <h3 className="mt-0.5 text-base font-semibold text-[#171717]">
                    {decResult.round_trip_match
                      ? 'Authenticated & Verified Byte-for-Byte'
                      : 'Verification Mismatch'}
                  </h3>
                </div>
              </div>

              {decResult.round_trip_match && (
                <button
                  type="button"
                  disabled={downloading !== null || cleaning}
                  onClick={() => void handleDownload('recovered')}
                  className="inline-flex items-center gap-1.5 rounded-sm border border-[#171717] bg-[#171717] px-4 py-2 text-sm font-medium text-white transition hover:bg-[#333333] disabled:opacity-50"
                >
                  <Download className="h-3.5 w-3.5" />
                  {downloading === 'recovered' ? 'Preparing recovered file…' : 'Download recovered .txt'}
                </button>
              )}
            </div>

            <div className="mt-4 grid gap-4 text-xs sm:grid-cols-4">
              <div className="border border-[#E5E5DF] bg-[#F8F8F5] p-3.5">
                <div className="font-mono text-[10px] uppercase text-[#777872]">Status</div>
                <div className="mt-1 font-mono font-semibold text-[#2F4F2F]">
                  {decResult.decryption_status}
                </div>
              </div>
              <div className="border border-[#E5E5DF] bg-[#F8F8F5] p-3.5">
                <div className="font-mono text-[10px] uppercase text-[#777872]">
                  Recovered Size
                </div>
                <div className="mt-1 font-mono text-[#171717]">
                  {decResult.recovered_size.toLocaleString()} bytes
                </div>
              </div>
              <div className="border border-[#E5E5DF] bg-[#F8F8F5] p-3.5">
                <div className="font-mono text-[10px] uppercase text-[#777872]">
                  Authenticated Chunks
                </div>
                <div className="mt-1 font-mono text-[#171717]">
                  {decResult.authenticated_chunks}
                </div>
              </div>
              <div className="border border-[#E5E5DF] bg-[#F8F8F5] p-3.5">
                <div className="font-mono text-[10px] uppercase text-[#777872]">
                  Byte-for-Byte Match
                </div>
                <div className="mt-1 flex items-center gap-1 font-mono font-semibold text-[#2F4F2F]">
                  <Check className="h-3.5 w-3.5" />
                  {decResult.round_trip_match ? 'MATCH' : 'FAIL'}
                </div>
              </div>
            </div>
          </section>
        </Reveal>
      )}
    </div>
  );
};
