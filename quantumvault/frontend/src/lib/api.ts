const rawBase = (import.meta.env.VITE_API_BASE_URL ?? '').trim().replace(/\/+$/, '');
const validBase = /^https?:\/\/.+$/i.test(rawBase) ? rawBase : '';

export function apiUrl(path: string): string {
  const normalizedPath = path.startsWith('/') ? path : `/${path}`;
  return validBase ? `${validBase}${normalizedPath}` : normalizedPath;
}
