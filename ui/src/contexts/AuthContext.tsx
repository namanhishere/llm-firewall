import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from "react"
import api, { AUTH_TOKEN_KEY } from "@/lib/api"

interface AuthUser {
  username: string
  isAdmin: boolean
}

interface JwtPayload {
  sub: string
  is_admin: boolean
  exp: number
  iat: number
}

interface SessionInfo {
  session_id: string
  expires_at: string
  client_ip: string
  user_agent: string
  created_at: string
}

interface AuthContextValue {
  user: AuthUser | null
  isAuthenticated: boolean
  isLoading: boolean
  mustChangePassword: boolean
  login: (username: string, password: string) => Promise<{ mustChangePassword: boolean }>
  logout: () => Promise<void>
  changePassword: (oldPassword: string, newPassword: string) => Promise<void>
  clearMustChangePassword: () => void
}

const AuthContext = createContext<AuthContextValue | undefined>(undefined)

/** Decode a base64url-encoded JWT payload */
function decodeJwtPayload(token: string): JwtPayload | null {
  try {
    const parts = token.split(".")
    if (parts.length !== 3) return null
    const base64 = parts[1].replace(/-/g, "+").replace(/_/g, "/")
    const json = decodeURIComponent(
      atob(base64)
        .split("")
        .map((c) => "%" + ("00" + c.charCodeAt(0).toString(16)).slice(-2))
        .join(""),
    )
    return JSON.parse(json) as JwtPayload
  } catch {
    return null
  }
}

/** Check if a JWT token is expired */
function isTokenExpired(payload: JwtPayload): boolean {
  return payload.exp * 1000 < Date.now()
}

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<AuthUser | null>(null)
  const [isLoading, setIsLoading] = useState(true)
  const [mustChangePassword, setMustChangePassword] = useState(false)

  // On mount, check for existing session (cookie-based) or valid JWT token
  useEffect(() => {
    const checkSession = async () => {
      try {
        // First try cookie-based session
        const response = await api.get<SessionInfo>("/api/auth/session")
        const session = response.data
        setUser({ username: session.session_id.split("-")[0], isAdmin: true })
        setIsLoading(false)
        return
      } catch {
        // Fall back to JWT token check
        const token = localStorage.getItem(AUTH_TOKEN_KEY)
        if (token) {
          const payload = decodeJwtPayload(token)
          if (payload && !isTokenExpired(payload)) {
            setUser({ username: payload.sub, isAdmin: payload.is_admin })
            setIsLoading(false)
            return
          } else {
            localStorage.removeItem(AUTH_TOKEN_KEY)
          }
        }
        setIsLoading(false)
      }
    }

    checkSession()
  }, [])

  const login = useCallback(
    async (username: string, password: string) => {
      const response = await api.post<{
        token: string
        expires_at: string
        must_change_password: boolean
      }>("/api/auth/login", {
        username,
        password,
      })
      const { must_change_password } = response.data

      // Store JWT token for migration fallback (even though we use cookies)
      const token = response.data.token
      if (token) {
        localStorage.setItem(AUTH_TOKEN_KEY, token)
      }

      setUser({ username, isAdmin: true })
      setMustChangePassword(must_change_password)

      return { mustChangePassword: must_change_password }
    },
    [],
  )

  const logout = useCallback(async () => {
    try {
      await api.post("/api/auth/logout")
    } catch {
      // Continue with local cleanup even if API call fails
    } finally {
      localStorage.removeItem(AUTH_TOKEN_KEY)
      setUser(null)
      setMustChangePassword(false)
      window.location.href = "/login"
    }
  }, [])

  const changePassword = useCallback(
    async (oldPassword: string, newPassword: string) => {
      await api.post("/api/auth/password/change", {
        old_password: oldPassword,
        new_password: newPassword,
      })
      setMustChangePassword(false)
    },
    [],
  )

  const clearMustChangePassword = useCallback(() => {
    setMustChangePassword(false)
  }, [])

  const value = useMemo<AuthContextValue>(
    () => ({
      user,
      isAuthenticated: user !== null,
      isLoading,
      mustChangePassword,
      login,
      logout,
      changePassword,
      clearMustChangePassword,
    }),
    [user, isLoading, mustChangePassword, login, logout, changePassword, clearMustChangePassword],
  )

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext)
  if (!ctx) {
    throw new Error("useAuth must be used within an AuthProvider")
  }
  return ctx
}
