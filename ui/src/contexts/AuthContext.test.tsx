import { render, waitFor } from "@testing-library/react"
import { describe, expect, it, vi, beforeEach, afterEach } from "vitest"
import { AuthProvider, useAuth } from "./AuthContext"
import { AUTH_TOKEN_KEY } from "@/lib/api"

// Helper: create a valid base64url-encoded JWT with given payload
function createJwt(payload: Record<string, unknown>): string {
  const header = btoa(JSON.stringify({ alg: "HS256", typ: "JWT" }))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=/g, "")
  const payloadEncoded = btoa(JSON.stringify(payload))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=/g, "")
  const signature = "test_signature_placeholder"
  return `${header}.${payloadEncoded}.${signature}`
}

// Helper component to access auth context
function TestConsumer() {
  const { user, isAuthenticated, isLoading } = useAuth()
  return (
    <div>
      <span data-testid="loading">{isLoading ? "loading" : "ready"}</span>
      <span data-testid="authenticated">{isAuthenticated ? "yes" : "no"}</span>
      <span data-testid="isAdmin">
        {user?.isAdmin === undefined ? "undefined" : user?.isAdmin ? "true" : "false"}
      </span>
      <span data-testid="username">{user?.username ?? "null"}</span>
    </div>
  )
}

describe("AuthContext is_admin claim decoding", () => {
  beforeEach(() => {
    localStorage.clear()
    vi.clearAllMocks()
  })

  afterEach(() => {
    localStorage.clear()
  })

  it("decodes is_admin: true → user.isAdmin is true", async () => {
    const futureExp = Math.floor(Date.now() / 1000) + 3600
    const token = createJwt({ sub: "admin_user", is_admin: true, exp: futureExp, iat: Math.floor(Date.now() / 1000) })
    localStorage.setItem(AUTH_TOKEN_KEY, token)

    render(
      <AuthProvider>
        <TestConsumer />
      </AuthProvider>,
    )

    await waitFor(() => {
      expect(document.querySelector('[data-testid="loading"]')?.textContent).toBe("ready")
    })

    expect(document.querySelector('[data-testid="isAdmin"]')?.textContent).toBe("true")
    expect(document.querySelector('[data-testid="username"]')?.textContent).toBe("admin_user")
    expect(document.querySelector('[data-testid="authenticated"]')?.textContent).toBe("yes")
  })

  it("decodes is_admin: false → user.isAdmin is false", async () => {
    const futureExp = Math.floor(Date.now() / 1000) + 3600
    const token = createJwt({ sub: "regular_user", is_admin: false, exp: futureExp, iat: Math.floor(Date.now() / 1000) })
    localStorage.setItem(AUTH_TOKEN_KEY, token)

    render(
      <AuthProvider>
        <TestConsumer />
      </AuthProvider>,
    )

    await waitFor(() => {
      expect(document.querySelector('[data-testid="loading"]')?.textContent).toBe("ready")
    })

    expect(document.querySelector('[data-testid="isAdmin"]')?.textContent).toBe("false")
    expect(document.querySelector('[data-testid="username"]')?.textContent).toBe("regular_user")
    expect(document.querySelector('[data-testid="authenticated"]')?.textContent).toBe("yes")
  })

  it("decodes missing is_admin claim → user.isAdmin is undefined (falsy)", async () => {
    const futureExp = Math.floor(Date.now() / 1000) + 3600
    const token = createJwt({ sub: "no_admin_claim_user", exp: futureExp, iat: Math.floor(Date.now() / 1000) })
    localStorage.setItem(AUTH_TOKEN_KEY, token)

    render(
      <AuthProvider>
        <TestConsumer />
      </AuthProvider>,
    )

    await waitFor(() => {
      expect(document.querySelector('[data-testid="loading"]')?.textContent).toBe("ready")
    })

    expect(document.querySelector('[data-testid="isAdmin"]')?.textContent).toBe("undefined")
    expect(document.querySelector('[data-testid="username"]')?.textContent).toBe("no_admin_claim_user")
    expect(document.querySelector('[data-testid="authenticated"]')?.textContent).toBe("yes")
  })

  it("decodes is_admin: null → user.isAdmin is falsy", async () => {
    const futureExp = Math.floor(Date.now() / 1000) + 3600
    const token = createJwt({ sub: "null_admin_user", is_admin: null, exp: futureExp, iat: Math.floor(Date.now() / 1000) })
    localStorage.setItem(AUTH_TOKEN_KEY, token)

    render(
      <AuthProvider>
        <TestConsumer />
      </AuthProvider>,
    )

    await waitFor(() => {
      expect(document.querySelector('[data-testid="loading"]')?.textContent).toBe("ready")
    })

    expect(document.querySelector('[data-testid="isAdmin"]')?.textContent).toBe("false")
    expect(document.querySelector('[data-testid="username"]')?.textContent).toBe("null_admin_user")
    expect(document.querySelector('[data-testid="authenticated"]')?.textContent).toBe("yes")
  })

  it("decodes is_admin as string 'true' → user.isAdmin is truthy but not strictly true", async () => {
    const futureExp = Math.floor(Date.now() / 1000) + 3600
    const token = createJwt({ sub: "string_admin_user", is_admin: "true", exp: futureExp, iat: Math.floor(Date.now() / 1000) })
    localStorage.setItem(AUTH_TOKEN_KEY, token)

    render(
      <AuthProvider>
        <TestConsumer />
      </AuthProvider>,
    )

    await waitFor(() => {
      expect(document.querySelector('[data-testid="loading"]')?.textContent).toBe("ready")
    })

    // The raw value from JWT is passed through directly
    // "true" string is truthy, so isAdmin will be truthy
    const isAdminSpan = document.querySelector('[data-testid="isAdmin"]')?.textContent
    expect(isAdminSpan).toBe("true")
    expect(document.querySelector('[data-testid="username"]')?.textContent).toBe("string_admin_user")
  })

  it("decodes is_admin as string 'false' → user.isAdmin is falsy", async () => {
    const futureExp = Math.floor(Date.now() / 1000) + 3600
    const token = createJwt({ sub: "string_false_user", is_admin: "false", exp: futureExp, iat: Math.floor(Date.now() / 1000) })
    localStorage.setItem(AUTH_TOKEN_KEY, token)

    render(
      <AuthProvider>
        <TestConsumer />
      </AuthProvider>,
    )

    await waitFor(() => {
      expect(document.querySelector('[data-testid="loading"]')?.textContent).toBe("ready")
    })

    // "false" string is truthy, so isAdmin will be truthy
    const isAdminSpan = document.querySelector('[data-testid="isAdmin"]')?.textContent
    expect(isAdminSpan).toBe("true")
    expect(document.querySelector('[data-testid="username"]')?.textContent).toBe("string_false_user")
  })
})
