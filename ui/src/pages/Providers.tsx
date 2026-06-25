import { useState, type FormEvent } from "react"
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query"
import {
  Plus,
  Pencil,
  Trash2,
  Activity,
  Loader2,
  X,
  CheckCircle2,
  AlertTriangle,
  MinusCircle,
} from "lucide-react"
import api from "@/lib/api"
import { cn } from "@/lib/utils"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { Skeleton } from "@/components/ui/skeleton"
import {
  Card,
  CardContent,
} from "@/components/ui/card"

/* -------------------------------------------------------------------------- */
/*  Types                                                                     */
/* -------------------------------------------------------------------------- */

interface ModelMapping {
  gateway_model: string
  provider_model: string
}

interface Provider {
  id: string
  name: string
  base_url: string
  protocol_type: string
  secret_alias: string
  timeout_ms: number
  retry_count: number
  fallback_priority: number
  model_mappings: ModelMapping[]
  enabled: boolean
  health_status?: "ok" | "degraded" | "down"
  health_latency_ms?: number
  health_checked_at?: string
}

interface ProviderFormData {
  name: string
  base_url: string
  protocol_type: string
  secret_alias: string
  timeout_ms: number
  retry_count: number
  fallback_priority: number
  model_mappings: ModelMapping[]
}

interface HealthTestResult {
  status: "ok" | "degraded" | "down"
  latency_ms: number
  message?: string
}

/* -------------------------------------------------------------------------- */
/*  Constants                                                                 */
/* -------------------------------------------------------------------------- */

const PROTOCOL_OPTIONS = [
  { value: "anthropic", label: "Anthropic" },
  { value: "openai", label: "OpenAI" },
  { value: "google", label: "Google (Gemini)" },
  { value: "groq", label: "Groq" },
  { value: "custom", label: "Custom" },
] as const

const EMPTY_FORM: ProviderFormData = {
  name: "",
  base_url: "",
  protocol_type: "anthropic",
  secret_alias: "",
  timeout_ms: 30000,
  retry_count: 2,
  fallback_priority: 0,
  model_mappings: [],
}

/* -------------------------------------------------------------------------- */
/*  Helpers                                                                   */
/* -------------------------------------------------------------------------- */

function healthDot(status?: string) {
  const colors: Record<string, string> = {
    ok: "bg-green-500",
    degraded: "bg-orange-500",
    down: "bg-red-500",
  }
  const color = colors[status ?? ""] ?? "bg-gray-300"
  const label = status ?? "unknown"
  return (
    <span
      className={cn("inline-block size-3 rounded-full shrink-0", color)}
      title={`Health: ${label}`}
      aria-label={`Health status: ${label}`}
    />
  )
}

function statusBadge(enabled: boolean) {
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-xs font-medium",
        enabled
          ? "bg-green-100 text-green-700 dark:bg-green-900/30 dark:text-green-400"
          : "bg-muted text-muted-foreground",
      )}
    >
      {enabled ? (
        <CheckCircle2 className="size-3" />
      ) : (
        <MinusCircle className="size-3" />
      )}
      {enabled ? "Enabled" : "Disabled"}
    </span>
  )
}

/* -------------------------------------------------------------------------- */
/*  Dialog primitive (lightweight, accessible-ish)                            */
/* -------------------------------------------------------------------------- */

function Modal({
  open,
  onClose,
  title,
  children,
}: {
  open: boolean
  onClose: () => void
  title: string
  children: React.ReactNode
}) {
  if (!open) return null

  return (
    <div className="fixed inset-0 z-50 flex items-start justify-center pt-[10vh]">
      {/* Backdrop */}
      <div
        className="fixed inset-0 bg-black/50 backdrop-blur-sm"
        onClick={onClose}
        aria-hidden="true"
      />
      {/* Panel */}
      <div
        role="dialog"
        aria-modal="true"
        aria-label={title}
        className="relative z-10 w-full max-w-lg max-h-[85vh] overflow-y-auto rounded-xl border bg-card p-6 shadow-lg"
      >
        <div className="mb-4 flex items-center justify-between">
          <h2 className="text-lg font-semibold">{title}</h2>
          <Button variant="ghost" size="icon-sm" onClick={onClose}>
            <X className="size-4" />
          </Button>
        </div>
        {children}
      </div>
    </div>
  )
}

function ConfirmDialog({
  open,
  onClose,
  onConfirm,
  title,
  description,
  confirmLabel,
  variant = "destructive",
  loading = false,
}: {
  open: boolean
  onClose: () => void
  onConfirm: () => void
  title: string
  description: string
  confirmLabel: string
  variant?: "destructive" | "default"
  loading?: boolean
}) {
  if (!open) return null

  return (
    <div className="fixed inset-0 z-50 flex items-start justify-center pt-[15vh]">
      <div
        className="fixed inset-0 bg-black/50 backdrop-blur-sm"
        onClick={onClose}
        aria-hidden="true"
      />
      <div
        role="alertdialog"
        aria-modal="true"
        aria-label={title}
        className="relative z-10 w-full max-w-md rounded-xl border bg-card p-6 shadow-lg"
      >
        <h2 className="text-lg font-semibold">{title}</h2>
        <p className="mt-2 text-sm text-muted-foreground">{description}</p>
        <div className="mt-6 flex justify-end gap-3">
          <Button variant="outline" onClick={onClose} disabled={loading}>
            Cancel
          </Button>
          <Button variant={variant} onClick={onConfirm} disabled={loading}>
            {loading && <Loader2 className="size-4 animate-spin" />}
            {confirmLabel}
          </Button>
        </div>
      </div>
    </div>
  )
}

/* -------------------------------------------------------------------------- */
/*  Model Mappings editor                                                     */
/* -------------------------------------------------------------------------- */

function ModelMappingsEditor({
  mappings,
  onChange,
}: {
  mappings: ModelMapping[]
  onChange: (m: ModelMapping[]) => void
}) {
  function addRow() {
    onChange([...mappings, { gateway_model: "", provider_model: "" }])
  }

  function removeRow(idx: number) {
    onChange(mappings.filter((_, i) => i !== idx))
  }

  function updateRow(idx: number, field: keyof ModelMapping, value: string) {
    const next = mappings.map((m, i) =>
      i === idx ? { ...m, [field]: value } : m,
    )
    onChange(next)
  }

  return (
    <div className="space-y-2">
      <Label>Model Mappings</Label>
      {mappings.length === 0 && (
        <p className="text-xs text-muted-foreground">
          No model mappings defined. Map gateway model names to provider model
          names.
        </p>
      )}
      <div className="space-y-2">
        {mappings.map((m, i) => (
          <div key={i} className="flex items-center gap-2">
            <Input
              placeholder="gateway_model"
              value={m.gateway_model}
              onChange={(e) => updateRow(i, "gateway_model", e.target.value)}
              className="flex-1"
            />
            <span className="text-xs text-muted-foreground shrink-0">→</span>
            <Input
              placeholder="provider_model"
              value={m.provider_model}
              onChange={(e) => updateRow(i, "provider_model", e.target.value)}
              className="flex-1"
            />
            <Button
              variant="ghost"
              size="icon-sm"
              onClick={() => removeRow(i)}
              aria-label="Remove mapping"
            >
              <X className="size-4" />
            </Button>
          </div>
        ))}
      </div>
      <Button
        variant="outline"
        size="sm"
        onClick={addRow}
        type="button"
        className="w-full"
      >
        <Plus className="size-4" /> Add Mapping
      </Button>
    </div>
  )
}

/* -------------------------------------------------------------------------- */
/*  Provider Form (shared between Add and Edit)                               */
/* -------------------------------------------------------------------------- */

function ProviderForm({
  data,
  onChange,
  onSubmit,
  onCancel,
  submitLabel,
  isSubmitting,
  extraActions,
}: {
  data: ProviderFormData
  onChange: (d: ProviderFormData) => void
  onSubmit: (e: FormEvent) => void
  onCancel: () => void
  submitLabel: string
  isSubmitting: boolean
  extraActions?: React.ReactNode
}) {
  return (
    <form onSubmit={onSubmit} className="space-y-4">
      <div className="grid grid-cols-2 gap-4">
        <div className="space-y-2">
          <Label htmlFor="prov-name">Name *</Label>
          <Input
            id="prov-name"
            required
            value={data.name}
            onChange={(e) => onChange({ ...data, name: e.target.value })}
            placeholder="my-provider"
          />
        </div>
        <div className="space-y-2">
          <Label htmlFor="prov-protocol">Protocol</Label>
          <select
            id="prov-protocol"
            value={data.protocol_type}
            onChange={(e) =>
              onChange({ ...data, protocol_type: e.target.value })
            }
            className={cn(
              "h-9 w-full rounded-md border border-input bg-transparent px-3 py-1 text-sm shadow-xs transition-colors",
              "focus-visible:border-ring focus-visible:ring-[3px] focus-visible:ring-ring/50",
              "dark:bg-input/30",
            )}
          >
            {PROTOCOL_OPTIONS.map((p) => (
              <option key={p.value} value={p.value}>
                {p.label}
              </option>
            ))}
          </select>
        </div>
      </div>

      <div className="space-y-2">
        <Label htmlFor="prov-url">Base URL *</Label>
        <Input
          id="prov-url"
          required
          value={data.base_url}
          onChange={(e) => onChange({ ...data, base_url: e.target.value })}
          placeholder="https://api.anthropic.com"
        />
      </div>

      <div className="space-y-2">
        <Label htmlFor="prov-secret">Secret Alias</Label>
        <Input
          id="prov-secret"
          value={data.secret_alias}
          onChange={(e) => onChange({ ...data, secret_alias: e.target.value })}
          placeholder="my-anthropic-key"
        />
      </div>

      <div className="grid grid-cols-3 gap-4">
        <div className="space-y-2">
          <Label htmlFor="prov-timeout">Timeout (ms)</Label>
          <Input
            id="prov-timeout"
            type="number"
            min={1000}
            step={1000}
            value={data.timeout_ms}
            onChange={(e) =>
              onChange({ ...data, timeout_ms: Number(e.target.value) })
            }
          />
        </div>
        <div className="space-y-2">
          <Label htmlFor="prov-retry">Retry Count</Label>
          <Input
            id="prov-retry"
            type="number"
            min={0}
            max={10}
            value={data.retry_count}
            onChange={(e) =>
              onChange({ ...data, retry_count: Number(e.target.value) })
            }
          />
        </div>
        <div className="space-y-2">
          <Label htmlFor="prov-priority">Fallback Priority</Label>
          <Input
            id="prov-priority"
            type="number"
            min={0}
            value={data.fallback_priority}
            onChange={(e) =>
              onChange({ ...data, fallback_priority: Number(e.target.value) })
            }
          />
        </div>
      </div>

      <ModelMappingsEditor
        mappings={data.model_mappings}
        onChange={(m) => onChange({ ...data, model_mappings: m })}
      />

      <div className="flex items-center justify-between gap-3 pt-2">
        <div className="flex gap-3">{extraActions}</div>
        <div className="flex gap-3">
          <Button type="button" variant="outline" onClick={onCancel}>
            Cancel
          </Button>
          <Button type="submit" disabled={isSubmitting}>
            {isSubmitting && <Loader2 className="size-4 animate-spin" />}
            {submitLabel}
          </Button>
        </div>
      </div>
    </form>
  )
}

/* -------------------------------------------------------------------------- */
/*  Health Test Popup                                                         */
/* -------------------------------------------------------------------------- */

function HealthTestPopup({
  result,
  isLoading,
  error,
  onClose,
}: {
  result: HealthTestResult | null
  isLoading: boolean
  error: string | null
  onClose: () => void
}) {
  if (!isLoading && !result && !error) return null

  return (
    <div className="mt-3 rounded-lg border bg-card p-3">
      <div className="flex items-start justify-between">
        <div className="flex items-center gap-2">
          {isLoading ? (
            <>
              <Loader2 className="size-4 animate-spin text-muted-foreground" />
              <span className="text-sm text-muted-foreground">
                Testing health...
              </span>
            </>
          ) : error ? (
            <>
              <AlertTriangle className="size-4 text-red-500" />
              <span className="text-sm text-red-600">{error}</span>
            </>
          ) : result ? (
            <div className="flex items-center gap-3">
              <div className="flex items-center gap-2">
                {healthDot(result.status)}
                <span className="text-sm font-medium capitalize">
                  {result.status}
                </span>
              </div>
              <span className="text-sm text-muted-foreground">
                {result.latency_ms}ms
              </span>
            </div>
          ) : null}
        </div>
        <Button variant="ghost" size="icon-xs" onClick={onClose}>
          <X className="size-3" />
        </Button>
      </div>
    </div>
  )
}

/* -------------------------------------------------------------------------- */
/*  Table skeleton                                                            */
/* -------------------------------------------------------------------------- */

function TableSkeleton() {
  return (
    <div className="space-y-3">
      {Array.from({ length: 5 }).map((_, i) => (
        <div key={i} className="flex items-center gap-4">
          <Skeleton className="h-8 flex-1" />
          <Skeleton className="h-8 w-32" />
          <Skeleton className="h-8 w-24" />
          <Skeleton className="h-8 w-20" />
          <Skeleton className="h-8 w-16" />
          <Skeleton className="h-8 w-16" />
          <Skeleton className="h-8 w-28" />
        </div>
      ))}
    </div>
  )
}

/* -------------------------------------------------------------------------- */
/*  Main Page                                                                 */
/* -------------------------------------------------------------------------- */

export default function ProvidersPage() {
  const queryClient = useQueryClient()

  // --------------------------------------------------
  //  Query: list providers
  // --------------------------------------------------
  const {
    data: providers,
    isLoading,
    isError,
    error: listError,
  } = useQuery<Provider[]>({
    queryKey: ["providers"],
    queryFn: async () => {
      const res = await api.get("/api/admin/providers")
      return res.data
    },
  })

  // --------------------------------------------------
  //  Dialog state
  // --------------------------------------------------
  const [addOpen, setAddOpen] = useState(false)
  const [addForm, setAddForm] = useState<ProviderFormData>(EMPTY_FORM)

  const [editOpen, setEditOpen] = useState(false)
  const [editId, setEditId] = useState<string | null>(null)
  const [editForm, setEditForm] = useState<ProviderFormData>(EMPTY_FORM)

  const [confirmOpen, setConfirmOpen] = useState(false)
  const [confirmId, setConfirmId] = useState<string | null>(null)
  const [confirmAction, setConfirmAction] = useState<"disable" | "delete">(
    "disable",
  )

  // Health test state (keyed by provider id)
  const [healthTestId, setHealthTestId] = useState<string | null>(null)
  const [healthResult, setHealthResult] = useState<HealthTestResult | null>(
    null,
  )
  const [healthError, setHealthError] = useState<string | null>(null)

  // --------------------------------------------------
  //  Mutations
  // --------------------------------------------------
  const createMutation = useMutation({
    mutationFn: async (data: ProviderFormData) => {
      const res = await api.post("/api/admin/providers", data)
      return res.data
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["providers"] })
      setAddOpen(false)
      setAddForm(EMPTY_FORM)
    },
  })

  const updateMutation = useMutation({
    mutationFn: async ({
      id,
      data,
    }: {
      id: string
      data: ProviderFormData
    }) => {
      const res = await api.put(`/api/admin/providers/${id}`, data)
      return res.data
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["providers"] })
      setEditOpen(false)
      setEditId(null)
    },
  })

  const deleteMutation = useMutation({
    mutationFn: async (id: string) => {
      await api.delete(`/api/admin/providers/${id}`)
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["providers"] })
      setConfirmOpen(false)
      setConfirmId(null)
    },
  })

  const toggleMutation = useMutation({
    mutationFn: async ({
      id,
      enabled,
    }: {
      id: string
      enabled: boolean
    }) => {
      const res = await api.put(`/api/admin/providers/${id}`, { enabled })
      return res.data
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["providers"] })
    },
  })

  const healthMutation = useMutation({
    mutationFn: async (id: string) => {
      const res = await api.post<HealthTestResult>(
        `/api/admin/providers/${id}/test`,
      )
      return res.data
    },
    onSuccess: (result) => {
      setHealthResult(result)
      // Also refresh the list to get updated health status
      queryClient.invalidateQueries({ queryKey: ["providers"] })
    },
    onError: (err: Error) => {
      setHealthError(err.message ?? "Health check failed")
    },
  })

  // --------------------------------------------------
  //  Handlers
  // --------------------------------------------------
  function openAddDialog() {
    setAddForm(EMPTY_FORM)
    setAddOpen(true)
  }

  function openEditDialog(provider: Provider) {
    setEditId(provider.id)
    setEditForm({
      name: provider.name,
      base_url: provider.base_url,
      protocol_type: provider.protocol_type,
      secret_alias: provider.secret_alias,
      timeout_ms: provider.timeout_ms,
      retry_count: provider.retry_count,
      fallback_priority: provider.fallback_priority,
      model_mappings: provider.model_mappings ?? [],
    })
    setEditOpen(true)
    // Reset health state
    setHealthTestId(null)
    setHealthResult(null)
    setHealthError(null)
  }

  function handleAddSubmit(e: FormEvent) {
    e.preventDefault()
    createMutation.mutate(addForm)
  }

  function handleEditSubmit(e: FormEvent) {
    e.preventDefault()
    if (!editId) return
    updateMutation.mutate({ id: editId, data: editForm })
  }

  function requestDisable(provider: Provider) {
    if (provider.enabled) {
      setConfirmId(provider.id)
      setConfirmAction("disable")
      setConfirmOpen(true)
    } else {
      // Enable directly
      toggleMutation.mutate({ id: provider.id, enabled: true })
    }
  }

  function confirmDisableOrDelete() {
    if (!confirmId) return
    if (confirmAction === "disable") {
      toggleMutation.mutate({ id: confirmId, enabled: false })
      setConfirmOpen(false)
      setConfirmId(null)
    } else {
      deleteMutation.mutate(confirmId)
    }
  }

  function handleTestHealth(providerId: string) {
    setHealthTestId(providerId)
    setHealthResult(null)
    setHealthError(null)
    healthMutation.mutate(providerId)
  }

  function requestDelete(providerId: string) {
    setConfirmId(providerId)
    setConfirmAction("delete")
    setConfirmOpen(true)
  }

  // --------------------------------------------------
  //  Render
  // --------------------------------------------------
  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div>
          <p className="text-sm text-muted-foreground">
            Configure AI model providers, routing, and fallback order.
          </p>
        </div>
        <Button onClick={openAddDialog}>
          <Plus className="size-4" />
          Add Provider
        </Button>
      </div>

      {/* Error banner */}
      {isError && (
        <Card className="border-red-200 bg-red-50 dark:border-red-900 dark:bg-red-950">
          <CardContent className="flex items-center gap-3 py-4">
            <AlertTriangle className="size-5 shrink-0 text-red-500" />
            <p className="text-sm text-red-700 dark:text-red-300">
              Failed to load providers:{" "}
              {listError instanceof Error
                ? listError.message
                : "Unknown error"}
            </p>
          </CardContent>
        </Card>
      )}

      {/* Table */}
      {isLoading ? (
        <TableSkeleton />
      ) : providers && providers.length === 0 ? (
        <div className="flex flex-col items-center justify-center py-16 text-center">
          <ServerEmpty className="size-12 text-muted-foreground/40" />
          <h3 className="mt-4 text-lg font-semibold">No Providers</h3>
          <p className="mt-1 text-sm text-muted-foreground">
            Add your first AI model provider to get started.
          </p>
          <Button className="mt-4" onClick={openAddDialog}>
            <Plus className="size-4" /> Add Provider
          </Button>
        </div>
      ) : providers ? (
        <div className="overflow-x-auto rounded-lg border">
          <table className="w-full text-sm">
            <thead>
              <tr className="border-b bg-muted/50 text-left">
                <th className="px-4 py-3 font-medium">Name</th>
                <th className="px-4 py-3 font-medium">Base URL</th>
                <th className="px-4 py-3 font-medium">Protocol</th>
                <th className="px-4 py-3 font-medium">Secret Alias</th>
                <th className="px-4 py-3 font-medium">Status</th>
                <th className="px-4 py-3 font-medium">Health</th>
                <th className="px-4 py-3 font-medium">Latency</th>
                <th className="px-4 py-3 font-medium text-right">Actions</th>
              </tr>
            </thead>
            <tbody>
              {providers.map((provider) => (
                <tr
                  key={provider.id}
                  className="border-b transition-colors hover:bg-muted/30"
                >
                  <td className="px-4 py-3 font-medium">{provider.name}</td>
                  <td className="max-w-[200px] truncate px-4 py-3 text-muted-foreground">
                    {provider.base_url}
                  </td>
                  <td className="px-4 py-3">
                    <span className="inline-flex items-center rounded-md border bg-muted/50 px-2 py-0.5 text-xs font-medium">
                      {provider.protocol_type}
                    </span>
                  </td>
                  <td className="px-4 py-3 font-mono text-xs">
                    {provider.secret_alias || "—"}
                  </td>
                  <td className="px-4 py-3">
                    {statusBadge(provider.enabled)}
                  </td>
                  <td className="px-4 py-3">
                    <div className="flex items-center gap-2">
                      {healthDot(provider.health_status)}
                      <span className="text-xs capitalize text-muted-foreground">
                        {provider.health_status ?? "unchecked"}
                      </span>
                    </div>
                  </td>
                  <td className="px-4 py-3 text-muted-foreground">
                    {provider.health_latency_ms != null
                      ? `${provider.health_latency_ms}ms`
                      : "—"}
                  </td>
                  <td className="px-4 py-3">
                    <div className="flex items-center justify-end gap-1">
                      {/* Edit */}
                      <Button
                        variant="ghost"
                        size="icon-sm"
                        onClick={() => openEditDialog(provider)}
                        title="Edit provider"
                      >
                        <Pencil className="size-4" />
                      </Button>

                      {/* Test Health */}
                      <Button
                        variant="ghost"
                        size="icon-sm"
                        onClick={() => handleTestHealth(provider.id)}
                        disabled={healthMutation.isPending}
                        title="Test health"
                      >
                        {healthMutation.isPending &&
                        healthTestId === provider.id ? (
                          <Loader2 className="size-4 animate-spin" />
                        ) : (
                          <Activity className="size-4" />
                        )}
                      </Button>

                      {/* Enable / Disable */}
                      <Button
                        variant="ghost"
                        size="icon-sm"
                        onClick={() => requestDisable(provider)}
                        title={provider.enabled ? "Disable" : "Enable"}
                      >
                        {provider.enabled ? (
                          <MinusCircle className="size-4" />
                        ) : (
                          <CheckCircle2 className="size-4" />
                        )}
                      </Button>

                      {/* Delete */}
                      <Button
                        variant="ghost"
                        size="icon-sm"
                        onClick={() => requestDelete(provider.id)}
                        title="Delete provider"
                        className="text-destructive hover:text-destructive"
                      >
                        <Trash2 className="size-4" />
                      </Button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : null}

      {/* Health test result (for inline test in table) */}
      {healthTestId && (
        <div className="mt-3">
          <HealthTestPopup
            result={healthResult}
            isLoading={healthMutation.isPending}
            error={healthError}
            onClose={() => {
              setHealthTestId(null)
              setHealthResult(null)
              setHealthError(null)
            }}
          />
        </div>
      )}

      {/* ---- Add Provider Dialog ---- */}
      <Modal
        open={addOpen}
        onClose={() => setAddOpen(false)}
        title="Add Provider"
      >
        <ProviderForm
          data={addForm}
          onChange={setAddForm}
          onSubmit={handleAddSubmit}
          onCancel={() => setAddOpen(false)}
          submitLabel="Create Provider"
          isSubmitting={createMutation.isPending}
        />
        {createMutation.isError && (
          <p className="mt-3 text-sm text-destructive">
            {createMutation.error && typeof createMutation.error === 'object' && 'response' in createMutation.error
              ? (createMutation.error as { response?: { data?: { message?: string } } }).response?.data?.message ?? "Failed to create provider"
              : "Failed to create provider"}
          </p>
        )}
      </Modal>

      {/* ---- Edit Provider Dialog ---- */}
      <Modal
        open={editOpen}
        onClose={() => setEditOpen(false)}
        title="Edit Provider"
      >
        <ProviderForm
          data={editForm}
          onChange={setEditForm}
          onSubmit={handleEditSubmit}
          onCancel={() => setEditOpen(false)}
          submitLabel="Save Changes"
          isSubmitting={updateMutation.isPending}
          extraActions={
            <Button
              type="button"
              variant="outline"
              onClick={() => editId && handleTestHealth(editId)}
              disabled={healthMutation.isPending}
            >
              {healthMutation.isPending &&
              healthTestId === editId ? (
                <Loader2 className="size-4 animate-spin" />
              ) : (
                <Activity className="size-4" />
              )}
              Test Health
            </Button>
          }
        />
        {updateMutation.isError && (
          <p className="mt-3 text-sm text-destructive">
            {updateMutation.error && typeof updateMutation.error === 'object' && 'response' in updateMutation.error
              ? (updateMutation.error as { response?: { data?: { message?: string } } }).response?.data?.message ?? "Failed to update provider"
              : "Failed to update provider"}
          </p>
        )}
        {/* Health test result in edit dialog */}
        {editId && healthTestId === editId && (
          <HealthTestPopup
            result={healthResult}
            isLoading={healthMutation.isPending}
            error={healthError}
            onClose={() => {
              setHealthTestId(null)
              setHealthResult(null)
              setHealthError(null)
            }}
          />
        )}
      </Modal>

      {/* ---- Confirmation Dialog ---- */}
      <ConfirmDialog
        open={confirmOpen}
        onClose={() => {
          setConfirmOpen(false)
          setConfirmId(null)
        }}
        onConfirm={confirmDisableOrDelete}
        title={
          confirmAction === "disable" ? "Disable Provider" : "Delete Provider"
        }
        description={
          confirmAction === "disable"
            ? "This provider will stop receiving requests. You can re-enable it later."
            : "This action cannot be undone. All configuration for this provider will be permanently removed."
        }
        confirmLabel={confirmAction === "disable" ? "Disable" : "Delete"}
        variant={confirmAction === "delete" ? "destructive" : "default"}
        loading={
          confirmAction === "delete"
            ? deleteMutation.isPending
            : toggleMutation.isPending
        }
      />
    </div>
  )
}

/* -------------------------------------------------------------------------- */
/*  Empty-state icon                                                          */
/* -------------------------------------------------------------------------- */

function ServerEmpty({ className }: { className?: string }) {
  return (
    <svg
      className={className}
      xmlns="http://www.w3.org/2000/svg"
      width="24"
      height="24"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.5"
      strokeLinecap="round"
      strokeLinejoin="round"
    >
      <rect width="20" height="8" x="2" y="2" rx="2" ry="2" />
      <rect width="20" height="8" x="2" y="14" rx="2" ry="2" />
      <line x1="6" x2="6.01" y1="6" y2="6" />
      <line x1="6" x2="6.01" y1="18" y2="18" />
    </svg>
  )
}
