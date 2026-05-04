const BACKEND_API = import.meta.env.VITE_BACKEND_API || 'http://localhost:5000';

export const AUTH_TOKEN_KEY = 'siem-auth-token';
export const AUTH_USER_KEY = 'siem-auth-user';

export function getAuthToken(): string | null {
  return localStorage.getItem(AUTH_TOKEN_KEY);
}

export function isAuthenticated(): boolean {
  return Boolean(getAuthToken());
}

/** Returns the logged-in user's email, decoded from the JWT payload. */
export function getCurrentUser(): string {
  // Prefer cached value for speed
  const cached = localStorage.getItem(AUTH_USER_KEY);
  if (cached) return cached;
  // Fallback: decode JWT payload
  try {
    const token = getAuthToken();
    if (!token) return 'Unknown';
    const payload = JSON.parse(atob(token.split('.')[1]));
    return payload.sub || payload.identity || payload.email || 'Unknown';
  } catch {
    return 'Unknown';
  }
}

export function loginUser(token: string): void {
  localStorage.setItem(AUTH_TOKEN_KEY, token);
  // Cache the identity from the JWT so getCurrentUser() is instant
  try {
    const payload = JSON.parse(atob(token.split('.')[1]));
    const identity = payload.sub || payload.identity || payload.email || '';
    if (identity) localStorage.setItem(AUTH_USER_KEY, identity);
  } catch { /* ignore */ }
}

export function logoutUser(): void {
  localStorage.removeItem(AUTH_TOKEN_KEY);
  localStorage.removeItem(AUTH_USER_KEY);
}

export function getAuthHeaders(): Record<string, string> {
  const token = getAuthToken();
  return token ? { Authorization: `Bearer ${token}` } : {};
}

export async function loginWithEmail(email: string): Promise<{ token: string } | { error: string }> {
  try {
    const response = await fetch(`${BACKEND_API}/auth/login`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ email }),
    });

    if (!response.ok) {
      const error = await response.json();
      return { error: error.error || 'Login failed' };
    }

    const data = await response.json();
    return { token: data.token };
  } catch (error) {
    return { error: 'Network error' };
  }
}
