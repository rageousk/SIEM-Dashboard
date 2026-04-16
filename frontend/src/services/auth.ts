const BACKEND_API = import.meta.env.VITE_BACKEND_API || 'http://localhost:5000';

export const AUTH_TOKEN_KEY = 'siem-auth-token';

export function getAuthToken(): string | null {
  return localStorage.getItem(AUTH_TOKEN_KEY);
}

export function isAuthenticated(): boolean {
  return Boolean(getAuthToken());
}

export function loginUser(token: string): void {
  localStorage.setItem(AUTH_TOKEN_KEY, token);
}

export function logoutUser(): void {
  localStorage.removeItem(AUTH_TOKEN_KEY);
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
