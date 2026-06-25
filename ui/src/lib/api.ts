import axios from "axios"

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

export type ApprovalStatus = "pending" | "approved" | "rejected" | "expired" | "pending_approval"

export interface ApprovalEntry {
  id: number
  command_check_id: number
  status: ApprovalStatus
  source: string
  tool_name: string
  redacted_payload: string
  policy_decision: string
  expires_at?: string
  resolved_at?: string
  decision_reason?: string
  approved_by?: string
  created_at: string
}

export interface ApprovalsResponse {
  approvals: ApprovalEntry[]
  total: number
}

export interface ApprovalDecisionRequest {
  reason: string
}

export interface ApprovalDecisionResponse {
  message: string
  id: number
}

// ---------------------------------------------------------------------------
// Client
// ---------------------------------------------------------------------------

const AUTH_TOKEN_KEY = "auth_token"
const CSRF_TOKEN_KEY = "csrf_token"

const api = axios.create({
  baseURL: "/",
  headers: { "Content-Type": "application/json" },
  withCredentials: true,
})

/** Read CSRF token from memory and attach to request headers */
api.interceptors.request.use((config) => {
  const csrfToken = sessionStorage.getItem(CSRF_TOKEN_KEY)
  if (csrfToken && config.headers) {
    config.headers["X-CSRF-Token"] = csrfToken
  }
  return config
})

/** Read token from localStorage and attach Authorization header (JWT fallback) */
api.interceptors.request.use((config) => {
  const token = localStorage.getItem(AUTH_TOKEN_KEY)
  if (token && config.headers) {
    config.headers.Authorization = `Bearer ${token}`
  }
  return config
})

/** Store CSRF token from response headers */
api.interceptors.response.use((response) => {
  const csrfToken = response.headers["x-csrf-token"]
  if (csrfToken) {
    sessionStorage.setItem(CSRF_TOKEN_KEY, csrfToken)
  }
  return response
})

/** On 401, clear tokens and redirect to login (unless already there) */
api.interceptors.response.use(
  (response) => response,
  (error) => {
    if (
      error.response?.status === 401 &&
      window.location.pathname !== "/login"
    ) {
      localStorage.removeItem(AUTH_TOKEN_KEY)
      sessionStorage.removeItem(CSRF_TOKEN_KEY)
      window.location.href = "/login?expired=true"
    }
    return Promise.reject(error)
  },
)

export { AUTH_TOKEN_KEY, CSRF_TOKEN_KEY }
export default api

// ---------------------------------------------------------------------------
// Approval API helpers
// ---------------------------------------------------------------------------

export async function listApprovals(status?: string): Promise<ApprovalsResponse> {
  const params: Record<string, string> = {}
  if (status && status !== "all") params.status = status
  const res = await api.get<ApprovalsResponse>("/api/admin/approvals", { params })
  return res.data
}

export async function approveApproval(id: number, reason: string): Promise<ApprovalDecisionResponse> {
  const res = await api.post<ApprovalDecisionResponse>(`/api/admin/approvals/${id}/approve`, {
    reason,
  } as ApprovalDecisionRequest)
  return res.data
}

export async function rejectApproval(id: number, reason: string): Promise<ApprovalDecisionResponse> {
  const res = await api.post<ApprovalDecisionResponse>(`/api/admin/approvals/${id}/reject`, {
    reason,
  } as ApprovalDecisionRequest)
  return res.data
}
