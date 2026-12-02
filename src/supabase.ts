import { createClient, type SupabaseClient } from '@supabase/supabase-js';

export interface SupabasePublicConfig {
  configured: boolean;
  url: string | null;
  anonKey: string | null;
}

let cachedConfigPromise: Promise<SupabasePublicConfig> | null = null;
let cachedClient: SupabaseClient | null = null;
let cachedClientKey = '';

const FALLBACK_URL =
  typeof import.meta !== 'undefined' && import.meta.env?.VITE_SUPABASE_URL
    ? String(import.meta.env.VITE_SUPABASE_URL).trim()
    : '';
const FALLBACK_ANON_KEY =
  typeof import.meta !== 'undefined' && import.meta.env?.VITE_SUPABASE_ANON_KEY
    ? String(import.meta.env.VITE_SUPABASE_ANON_KEY).trim()
    : '';

export async function getSupabasePublicConfig(): Promise<SupabasePublicConfig> {
  if (!cachedConfigPromise) {
    cachedConfigPromise = (async () => {
      try {
        const res = await fetch('/api/v1/auth/supabase-config', {
          credentials: 'include',
          headers: { 'X-Requested-With': 'CCK-Console' },
        });
        if (res.ok) {
          const data = (await res.json().catch(() => null)) as SupabasePublicConfig | null;
          if (data && typeof data.configured === 'boolean') {
            return {
              configured: Boolean(data.configured && data.url && data.anonKey),
              url: data.url || null,
              anonKey: data.anonKey || null,
            };
          }
        }
      } catch {
        // Fallback to Vite public env vars when server probe fails
      }
      const hasFallback = Boolean(FALLBACK_URL && FALLBACK_ANON_KEY);
      return {
        configured: hasFallback,
        url: hasFallback ? FALLBACK_URL : null,
        anonKey: hasFallback ? FALLBACK_ANON_KEY : null,
      };
    })();
  }
  return cachedConfigPromise;
}

export async function getSupabaseClient(): Promise<SupabaseClient | null> {
  const cfg = await getSupabasePublicConfig();
  if (!cfg.configured || !cfg.url || !cfg.anonKey) {
    return null;
  }
  const cacheKey = `${cfg.url}::${cfg.anonKey}`;
  if (cachedClient && cachedClientKey === cacheKey) {
    return cachedClient;
  }
  cachedClient = createClient(cfg.url, cfg.anonKey, {
    auth: {
      persistSession: true,
      storage: typeof window !== 'undefined' ? window.sessionStorage : undefined,
      autoRefreshToken: false,
      detectSessionInUrl: true,
    },
  });
  cachedClientKey = cacheKey;
  return cachedClient;
}

export function formatSupabaseAuthError(err: unknown): string {
  const msg = err instanceof Error ? err.message : String(err || 'Unknown Supabase authentication error');
  if (msg.toLowerCase().includes('not configured')) {
    return 'Email reset links require Supabase Auth (SUPABASE_URL & NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY).';
  }
  if (msg.toLowerCase().includes('network') || msg.toLowerCase().includes('fetch')) {
    return 'Network error while reaching authentication service. Check your connection and retry.';
  }
  return msg;
}

export async function updateSupabasePassword(newPassword: string): Promise<string | null> {
  const client = await getSupabaseClient();
  if (!client) {
    throw new Error('Supabase Auth is not configured on this server.');
  }
  const { data, error } = await client.auth.updateUser({ password: newPassword });
  if (error) {
    throw error;
  }
  const { data: sessData } = await client.auth.getSession();
  return sessData.session?.access_token ?? (data.user ? null : null);
}

export async function signOutSupabase(): Promise<void> {
  if (!cachedClient) {
    const client = await getSupabaseClient().catch(() => null);
    if (!client) return;
  }
  await cachedClient?.auth.signOut().catch(() => {});
}

export function subscribeToSupabaseAuth(
  callback: (accessToken: string | null, event?: string) => void
): () => void {
  let active = true;
  let unsubscribeFn: (() => void) | null = null;

  void (async () => {
    const client = await getSupabaseClient().catch(() => null);
    if (!active) return;
    if (!client) {
      callback(null);
      return;
    }

    const hashIsRecovery =
      typeof window !== 'undefined' &&
      (window.location.hash.includes('type=recovery') || window.location.search.includes('type=recovery'));

    const { data: sessionData } = await client.auth.getSession().catch(() => ({ data: { session: null } }));
    if (!active) return;
    callback(sessionData.session?.access_token ?? null, hashIsRecovery ? 'PASSWORD_RECOVERY' : undefined);

    const { data: listener } = client.auth.onAuthStateChange((event, session) => {
      if (!active) return;
      callback(session?.access_token ?? null, event);
    });
    unsubscribeFn = () => listener.subscription.unsubscribe();
  })();

  return () => {
    active = false;
    unsubscribeFn?.();
  };
}
