import { useState, useCallback } from "react"
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query"
import {
  AlertTriangle,
  Shield,
  Users,
  Server,
  CheckCircle,
  Loader2,
  Search,
  Ban,
  Play,
  EyeOff,
  XCircle,
} from "lucide-react"
import api from "@/lib/api"
import { cn } from "@/lib/utils"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Badge } from "@/components/ui/badge"
import { Skeleton } from "@/components/ui/skeleton"
import { Separator } from "@/components/ui/separator"
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card"
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog"

// ── Types ───────────────────────────────────────────────────────────────────

type KillSwitchState =
  | "normal"
  | "readonly"
  | "blocked"
  | "commands_disabled"

type GlobalAction =
  | "global_block"
  | "global_readonly"
  | "commands_disabled"
  | "normal"

type EntityAction =
  | "disable_user"
  | "enable_user"
  | "disable_provider"
  | "enable_provider"

interface DisabledUser {
  user_id: number
  username: string
}

interface DisabledProvider {
  provider_id: number
  name: string
}

interface KillSwitchData {
  state: KillSwitchState
  disabled_users: DisabledUser[]
  disabled_providers: DisabledProvider[]
}

interface KillSwitchResponse {
  message: string
}

interface ConfirmDialog {
  open: boolean
  title: string
  description: string
  action: GlobalAction
}

// ── Status Config ───────────────────────────────────────────────────────────

const STATUS_CONFIG: Record<
  KillSwitchState,
  {
    label: string
    icon: React.ComponentType<{ className?: string }>
    bannerClass: string
    badgeClass: string
    badgeVariant: "default" | "destructive" | "secondary" | "outline"
  }
> = {
  normal: {
    label: "NORMAL OPERATION",
    icon: CheckCircle,
    bannerClass:
      "border-emerald-600/30 bg-emerald-600/10 text-emerald-700 dark:border-emerald-500/20 dark:bg-emerald-500/10 dark:text-emerald-400",
    badgeClass: "bg-emerald-600 text-white hover:bg-emerald-700",
    badgeVariant: "default",
  },
  readonly: {
    label: "READ-ONLY MODE",
    icon: EyeOff,
    bannerClass:
      "border-amber-500/30 bg-amber-500/10 text-amber-700 dark:border-amber-400/20 dark:bg-amber-400/10 dark:text-amber-400",
    badgeClass: "bg-amber-500 text-white hover:bg-amber-600",
    badgeVariant: "secondary",
  },
  blocked: {
    label: "GLOBAL BLOCK ACTIVE",
    icon: XCircle,
    bannerClass:
      "border-red-600/30 bg-red-600/10 text-red-700 dark:border-red-500/20 dark:bg-red-500/10 dark:text-red-400",
    badgeClass: "bg-red-600 text-white hover:bg-red-700",
    badgeVariant: "destructive",
  },
  commands_disabled: {
    label: "COMMANDS DISABLED",
    icon: Ban,
    bannerClass:
      "border-orange-500/30 bg-orange-500/10 text-orange-700 dark:border-orange-400/20 dark:bg-orange-400/10 dark:text-orange-400",
    badgeClass: "bg-orange-500 text-white hover:bg-orange-600",
    badgeVariant: "secondary",
  },
}

interface GlobalActionDef {
  action: GlobalAction
  label: string
  icon: React.ComponentType<{ className?: string }>
  variant: "destructive" | "default" | "secondary" | "outline"
  buttonClass: string
  confirmTitle: string
  confirmDescription: string
  confirmActionVariant: "destructive" | "default" | "secondary" | "outline"
}

const GLOBAL_ACTIONS: GlobalActionDef[] = [
  {
    action: "global_block",
    label: "GLOBAL BLOCK",
    icon: XCircle,
    variant: "destructive",
    buttonClass: "bg-red-600 hover:bg-red-700 text-white border-red-700",
    confirmTitle: "Activate Global Block",
    confirmDescription:
      "This will reject ALL API requests immediately. No traffic will pass through the gateway. Are you sure?",
    confirmActionVariant: "destructive",
  },
  {
    action: "global_readonly",
    label: "READ-ONLY MODE",
    icon: EyeOff,
    variant: "outline",
    buttonClass:
      "border-amber-500 bg-amber-500 text-white hover:bg-amber-600 hover:border-amber-600",
    confirmTitle: "Enable Read-Only Mode",
    confirmDescription:
      "This will block all upstream calls but allow health checks. Continue?",
    confirmActionVariant: "default",
  },
  {
    action: "commands_disabled",
    label: "DISABLE COMMANDS",
    icon: Ban,
    variant: "outline",
    buttonClass:
      "border-orange-500 bg-orange-500 text-white hover:bg-orange-600 hover:border-orange-600",
    confirmTitle: "Disable Commands",
    confirmDescription:
      "This will block all command/tool execution requests. Continue?",
    confirmActionVariant: "default",
  },
  {
    action: "normal",
    label: "NORMAL OPERATION",
    icon: Play,
    variant: "outline",
    buttonClass:
      "border-emerald-600 bg-emerald-600 text-white hover:bg-emerald-700 hover:border-emerald-700",
    confirmTitle: "Return to Normal",
    confirmDescription:
      "This will restore normal gateway operation. All requests will be allowed. Continue?",
    confirmActionVariant: "default",
  },
]

// ── Status Banner ───────────────────────────────────────────────────────────

function StatusBanner({ state }: { state: KillSwitchState }) {
  const config = STATUS_CONFIG[state]
  const Icon = config.icon

  return (
    <div
      className={cn(
        "flex items-center gap-4 rounded-xl border px-6 py-5",
        config.bannerClass,
      )}
    >
      <div className="flex size-12 shrink-0 items-center justify-center rounded-full bg-current/10">
        <Icon className="size-6" />
      </div>
      <div className="flex-1">
        <p className="text-sm font-medium opacity-80">Current Status</p>
        <p className="text-2xl font-bold tracking-tight">{config.label}</p>
      </div>
      <Badge
        variant={config.badgeVariant}
        className={cn("px-3 py-1 text-sm font-semibold", config.badgeClass)}
      >
        {config.label}
      </Badge>
    </div>
  )
}

// ── Feedback Message ────────────────────────────────────────────────────────

function FeedbackMessage({
  type,
  message,
}: {
  type: "success" | "error"
  message: string
}) {
  return (
    <div
      className={cn(
        "rounded-lg px-4 py-3 text-sm font-medium",
        type === "success"
          ? "border border-emerald-500/30 bg-emerald-600/10 text-emerald-700 dark:text-emerald-400"
          : "border border-red-500/30 bg-red-600/10 text-red-700 dark:text-red-400",
      )}
    >
      {type === "success" ? (
        <CheckCircle className="mr-2 inline size-4" />
      ) : (
        <AlertTriangle className="mr-2 inline size-4" />
      )}
      {message}
    </div>
  )
}

// ── Main Page ───────────────────────────────────────────────────────────────

export default function KillSwitchPage() {
  const queryClient = useQueryClient()

  // ── Fetch state ─────────────────────────────────────────────────────────

  const {
    data,
    isLoading,
    error,
    refetch,
  } = useQuery<KillSwitchData>({
    queryKey: ["killswitch"],
    queryFn: async () => {
      const res = await api.get<KillSwitchData>("/api/admin/killswitch")
      return res.data
    },
    refetchInterval: 15_000,
  })

  // ── Confirm dialog state ─────────────────────────────────────────────────

  const [confirmDialog, setConfirmDialog] = useState<ConfirmDialog>({
    open: false,
    title: "",
    description: "",
    action: "normal",
  })

  const openConfirm = useCallback(
    (actionDef: GlobalActionDef) => {
      setConfirmDialog({
        open: true,
        title: actionDef.confirmTitle,
        description: actionDef.confirmDescription,
        action: actionDef.action,
      })
    },
    [],
  )

  const closeConfirm = useCallback(() => {
    setConfirmDialog((prev) => ({ ...prev, open: false }))
  }, [])

  // ── Feedback state ───────────────────────────────────────────────────────

  const [feedback, setFeedback] = useState<{
    type: "success" | "error"
    message: string
  } | null>(null)

  const showFeedback = useCallback(
    (type: "success" | "error", message: string) => {
      setFeedback({ type, message })
      setTimeout(() => setFeedback(null), 5000)
    },
    [],
  )

  // ── Mutations ────────────────────────────────────────────────────────────

  const globalMutation = useMutation({
    mutationFn: async (action: GlobalAction) => {
      const res = await api.post<KillSwitchResponse>(
        "/api/admin/killswitch",
        { action },
      )
      return res.data
    },
    onSuccess: (data, action) => {
      const labels: Record<string, string> = {
        global_block: "Global block activated",
        global_readonly: "Read-only mode enabled",
        commands_disabled: "Commands disabled",
        normal: "Normal operation restored",
      }
      showFeedback("success", labels[action] ?? data.message)
      queryClient.invalidateQueries({ queryKey: ["killswitch"] })
      closeConfirm()
    },
    onError: (err: unknown) => {
      const msg =
        err instanceof Error ? err.message : "Action failed"
      showFeedback("error", msg)
      closeConfirm()
    },
  })

  const entityMutation = useMutation({
    mutationFn: async ({
      action,
      target,
    }: {
      action: EntityAction
      target: string
    }) => {
      const res = await api.post<KillSwitchResponse>(
        "/api/admin/killswitch",
        { action, target },
      )
      return res.data
    },
    onSuccess: (data, vars) => {
      const labels: Record<string, string> = {
        disable_user: `User disabled`,
        enable_user: `User enabled`,
        disable_provider: `Provider disabled`,
        enable_provider: `Provider enabled`,
      }
      showFeedback("success", labels[vars.action] ?? data.message)
      queryClient.invalidateQueries({ queryKey: ["killswitch"] })
      refetch()
    },
    onError: (err: unknown) => {
      const msg =
        err instanceof Error ? err.message : "Action failed"
      showFeedback("error", msg)
    },
  })

  // ── User search state ───────────────────────────────────────────────────

  const [userSearch, setUserSearch] = useState("")

  // ── Derived data ────────────────────────────────────────────────────────

  const currentState: KillSwitchState = data?.state ?? "normal"
  const disabledUsers = data?.disabled_users ?? []
  const disabledProviders = data?.disabled_providers ?? []

  const filteredUsers = disabledUsers.filter((u) =>
    u.username.toLowerCase().includes(userSearch.toLowerCase()),
  )

  // ── Guard: loading / error ──────────────────────────────────────────────

  if (isLoading) {
    return (
      <div className="space-y-6">
        {/* Banner skeleton */}
        <Skeleton className="h-24 w-full rounded-xl" />

        {/* Global controls skeleton */}
        <Card>
          <CardHeader>
            <Skeleton className="h-5 w-36" />
            <Skeleton className="h-4 w-64" />
          </CardHeader>
          <CardContent>
            <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
              {Array.from({ length: 4 }).map((_, i) => (
                <Skeleton key={i} className="h-14 w-full rounded-lg" />
              ))}
            </div>
          </CardContent>
        </Card>

        {/* User/Provider skeletons */}
        <div className="grid gap-6 lg:grid-cols-2">
          {Array.from({ length: 2 }).map((_, i) => (
            <Card key={i}>
              <CardHeader>
                <Skeleton className="h-5 w-32" />
                <Skeleton className="h-4 w-48" />
              </CardHeader>
              <CardContent className="space-y-3">
                <Skeleton className="h-16 w-full rounded-lg" />
                <Skeleton className="h-16 w-full rounded-lg" />
              </CardContent>
            </Card>
          ))}
        </div>
      </div>
    )
  }

  if (error) {
    return (
      <div className="flex min-h-[50vh] flex-col items-center justify-center gap-4 text-center">
        <AlertTriangle className="size-12 text-destructive" />
        <div>
          <h2 className="text-lg font-semibold">Failed to load</h2>
          <p className="mt-1 text-sm text-muted-foreground">
            Could not fetch kill switch status. The server may be unreachable.
          </p>
        </div>
        <Button variant="outline" onClick={() => refetch()}>
          Retry
        </Button>
      </div>
    )
  }

  // ── Render ───────────────────────────────────────────────────────────────

  return (
    <div className="space-y-6">
      {/* ── Status Banner ──────────────────────────────────────── */}
      <StatusBanner state={currentState} />

      {/* ── Feedback toast ─────────────────────────────────────── */}
      {feedback && (
        <FeedbackMessage type={feedback.type} message={feedback.message} />
      )}

      {/* ── Global Controls ────────────────────────────────────── */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Shield className="size-5" />
            Global Controls
          </CardTitle>
          <CardDescription>
            Emergency actions that affect the entire gateway. All global actions
            require confirmation.
          </CardDescription>
        </CardHeader>
        <CardContent>
          <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
            {GLOBAL_ACTIONS.map((def) => {
              const isActive =
                (def.action === "global_block" && currentState === "blocked") ||
                (def.action === "global_readonly" &&
                  currentState === "readonly") ||
                (def.action === "commands_disabled" &&
                  currentState === "commands_disabled") ||
                (def.action === "normal" && currentState === "normal")

              return (
                <Button
                  key={def.action}
                  variant={def.variant}
                  size="lg"
                  className={cn(
                    "h-auto flex-col gap-2 py-4",
                    def.buttonClass,
                    isActive && "ring-2 ring-offset-2 ring-current opacity-100",
                  )}
                  disabled={
                    globalMutation.isPending ||
                    (def.action === "normal" && currentState === "normal")
                  }
                  onClick={() => openConfirm(def)}
                >
                  {globalMutation.isPending ? (
                    <Loader2 className="size-5 animate-spin" />
                  ) : (
                    <def.icon className="size-5" />
                  )}
                  <span className="text-sm font-bold">{def.label}</span>
                </Button>
              )
            })}
          </div>
        </CardContent>
      </Card>

      {/* ── User & Provider Overrides ──────────────────────────── */}
      <div className="grid gap-6 lg:grid-cols-2">
        {/* ── User Overrides ──────────────────────────────────── */}
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <Users className="size-5" />
              User Overrides
            </CardTitle>
            <CardDescription>
              Instantly disable or re-enable individual users. No confirmation
              needed — every second counts.
            </CardDescription>
          </CardHeader>

          <CardContent className="space-y-4">
            {/* Search */}
            <div className="relative">
              <Search className="pointer-events-none absolute left-3 top-1/2 size-4 -translate-y-1/2 text-muted-foreground" />
              <Input
                placeholder="Search users by username..."
                className="pl-9"
                value={userSearch}
                onChange={(e) => setUserSearch(e.target.value)}
              />
            </div>

            {/* Disabled user list */}
            {disabledUsers.length === 0 ? (
              <p className="py-4 text-center text-sm text-muted-foreground">
                No users are currently disabled.
              </p>
            ) : filteredUsers.length === 0 ? (
              <p className="py-4 text-center text-sm text-muted-foreground">
                No users match your search.
              </p>
            ) : (
              <ul className="divide-y divide-border rounded-lg border">
                {filteredUsers.map((user) => (
                  <li
                    key={user.user_id}
                    className="flex items-center justify-between gap-3 px-4 py-3"
                  >
                    <div className="min-w-0 flex-1">
                      <p className="truncate text-sm font-medium">
                        {user.username}
                      </p>
                      <p className="text-xs text-muted-foreground">
                        ID: {user.user_id}
                      </p>
                    </div>
                    <Button
                      size="sm"
                      variant="default"
                      className="bg-emerald-600 hover:bg-emerald-700 text-white shrink-0"
                      disabled={entityMutation.isPending}
                      onClick={() =>
                        entityMutation.mutate({
                          action: "enable_user",
                          target: String(user.user_id),
                        })
                      }
                    >
                      {entityMutation.isPending ? (
                        <Loader2 className="size-4 animate-spin" />
                      ) : (
                        <Play className="size-4" />
                      )}
                      Enable
                    </Button>
                  </li>
                ))}
              </ul>
            )}

            <Separator />

            {/* Quick disable: search and enter username */}
            <div className="space-y-2">
              <p className="text-xs font-medium uppercase tracking-wider text-muted-foreground">
                Disable a User
              </p>
              <DisableEntityForm
                placeholder="Enter username to disable..."
                icon={Ban}
                buttonLabel="Disable"
                buttonClass="bg-red-600 hover:bg-red-700 text-white"
                isLoading={entityMutation.isPending}
                onSubmit={(username) =>
                  entityMutation.mutate({
                    action: "disable_user",
                    target: username,
                  })
                }
              />
            </div>
          </CardContent>
        </Card>

        {/* ── Provider Overrides ──────────────────────────────── */}
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <Server className="size-5" />
              Provider Overrides
            </CardTitle>
            <CardDescription>
              Instantly disable or re-enable individual providers. No
              confirmation needed.
            </CardDescription>
          </CardHeader>

          <CardContent className="space-y-4">
            {/* Disabled provider list */}
            {disabledProviders.length === 0 ? (
              <p className="py-4 text-center text-sm text-muted-foreground">
                No providers are currently disabled.
              </p>
            ) : (
              <ul className="divide-y divide-border rounded-lg border">
                {disabledProviders.map((provider) => (
                  <li
                    key={provider.provider_id}
                    className="flex items-center justify-between gap-3 px-4 py-3"
                  >
                    <div className="min-w-0 flex-1">
                      <p className="truncate text-sm font-medium">
                        {provider.name}
                      </p>
                      <p className="text-xs text-muted-foreground">
                        ID: {provider.provider_id}
                      </p>
                    </div>
                    <Button
                      size="sm"
                      variant="default"
                      className="bg-emerald-600 hover:bg-emerald-700 text-white shrink-0"
                      disabled={entityMutation.isPending}
                      onClick={() =>
                        entityMutation.mutate({
                          action: "enable_provider",
                          target: String(provider.provider_id),
                        })
                      }
                    >
                      {entityMutation.isPending ? (
                        <Loader2 className="size-4 animate-spin" />
                      ) : (
                        <Play className="size-4" />
                      )}
                      Enable
                    </Button>
                  </li>
                ))}
              </ul>
            )}

            <Separator />

            {/* Quick disable: enter provider ID or name */}
            <div className="space-y-2">
              <p className="text-xs font-medium uppercase tracking-wider text-muted-foreground">
                Disable a Provider
              </p>
              <DisableEntityForm
                placeholder="Enter provider ID or name..."
                icon={Ban}
                buttonLabel="Disable"
                buttonClass="bg-red-600 hover:bg-red-700 text-white"
                isLoading={entityMutation.isPending}
                onSubmit={(target) =>
                  entityMutation.mutate({
                    action: "disable_provider",
                    target,
                  })
                }
              />
            </div>
          </CardContent>
        </Card>
      </div>

      {/* ── Confirm Dialog ────────────────────────────────────── */}
      <AlertDialog
        open={confirmDialog.open}
        onOpenChange={(open) => {
          if (!open) closeConfirm()
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <div className="mx-auto flex size-12 items-center justify-center rounded-full bg-destructive/10">
              <AlertTriangle className="size-6 text-destructive" />
            </div>
            <AlertDialogTitle>{confirmDialog.title}</AlertDialogTitle>
            <AlertDialogDescription>
              {confirmDialog.description}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
              disabled={globalMutation.isPending}
              onClick={() => globalMutation.mutate(confirmDialog.action)}
            >
              {globalMutation.isPending && (
                <Loader2 className="mr-2 size-4 animate-spin" />
              )}
              Confirm
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  )
}

// ── Disable Form Sub-component ──────────────────────────────────────────────

function DisableEntityForm({
  placeholder,
  icon: Icon,
  buttonLabel,
  buttonClass,
  isLoading,
  onSubmit,
}: {
  placeholder: string
  icon: React.ComponentType<{ className?: string }>
  buttonLabel: string
  buttonClass: string
  isLoading: boolean
  onSubmit: (value: string) => void
}) {
  const [value, setValue] = useState("")

  return (
    <div className="flex gap-2">
      <Input
        placeholder={placeholder}
        value={value}
        onChange={(e) => setValue(e.target.value)}
        onKeyDown={(e) => {
          if (e.key === "Enter" && value.trim()) {
            onSubmit(value.trim())
            setValue("")
          }
        }}
        className="flex-1"
      />
      <Button
        className={cn("shrink-0", buttonClass)}
        disabled={isLoading || !value.trim()}
        onClick={() => {
          if (value.trim()) {
            onSubmit(value.trim())
            setValue("")
          }
        }}
      >
        {isLoading ? (
          <Loader2 className="size-4 animate-spin" />
        ) : (
          <Icon className="size-4" />
        )}
        <span>{buttonLabel}</span>
      </Button>
    </div>
  )
}
