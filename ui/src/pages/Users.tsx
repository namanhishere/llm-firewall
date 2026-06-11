import { useState, useCallback } from "react"
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query"
import {
  Copy,
  Check,
  Plus,
  Pencil,
  Ban,
  CircleCheck,
  AlertCircle,
  Users as UsersIcon,
  Shield,
} from "lucide-react"
import { useAuth } from "@/contexts/AuthContext"
import api from "@/lib/api"
import { cn } from "@/lib/utils"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { Badge } from "@/components/ui/badge"
import { Skeleton } from "@/components/ui/skeleton"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table"
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select"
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

// ── Types ──

interface UserResponse {
  id: number
  username: string
  internal_user_id: string
  masked_api_token: string
  allowed_providers: string[]
  allowed_models: string[]
  daily_token_quota: number
  monthly_token_quota: number
  command_permission_level: number
  enabled: boolean
  created_at: string
  updated_at: string
}

interface CreateUserResponse {
  user: UserResponse
  api_token: string
  api_token_prefix: string
  message: string
}

interface CreateUserPayload {
  username: string
  allowed_providers: string[]
  allowed_models: string[]
  daily_token_quota: number
  monthly_token_quota: number
  command_permission_level: number
}

interface UpdateUserPayload {
  allowed_providers?: string[]
  allowed_models?: string[]
  daily_token_quota?: number
  monthly_token_quota?: number
  command_permission_level?: number
  enabled?: boolean
}

// ── Helpers ──

const PERMISSION_LEVELS = [
  { value: 0, label: "LOW", color: "bg-emerald-100 text-emerald-700 dark:bg-emerald-900/40 dark:text-emerald-300" },
  { value: 1, label: "MEDIUM", color: "bg-amber-100 text-amber-700 dark:bg-amber-900/40 dark:text-amber-300" },
  { value: 2, label: "HIGH", color: "bg-orange-100 text-orange-700 dark:bg-orange-900/40 dark:text-orange-300" },
  { value: 3, label: "FULL", color: "bg-red-100 text-red-700 dark:bg-red-900/40 dark:text-red-300" },
] as const

function permBadge(level: number) {
  const p = PERMISSION_LEVELS.find((x) => x.value === level)
  return (
    <Badge variant="outline" className={cn("border-transparent font-semibold", p?.color)}>
      {p?.label ?? `Level ${level}`}
    </Badge>
  )
}

function statusBadge(enabled: boolean) {
  return enabled ? (
    <Badge className="border-transparent bg-emerald-100 text-emerald-700 dark:bg-emerald-900/40 dark:text-emerald-300 font-medium">
      Enabled
    </Badge>
  ) : (
    <Badge variant="secondary" className="font-medium opacity-60">
      Disabled
    </Badge>
  )
}

// ── Create / Edit form state ──

interface UserFormState {
  username: string
  allowed_providers: string
  allowed_models: string
  daily_token_quota: string
  monthly_token_quota: string
  command_permission_level: number
}

const emptyForm = (): UserFormState => ({
  username: "",
  allowed_providers: "",
  allowed_models: "",
  daily_token_quota: "100000",
  monthly_token_quota: "3000000",
  command_permission_level: 1,
})

function formFromUser(u: UserResponse): UserFormState {
  return {
    username: u.username,
    allowed_providers: u.allowed_providers.join(", "),
    allowed_models: u.allowed_models.join(", "),
    daily_token_quota: String(u.daily_token_quota),
    monthly_token_quota: String(u.monthly_token_quota),
    command_permission_level: u.command_permission_level,
  }
}

// ── Page component ──

export default function UsersPage() {
  const { user: authUser } = useAuth()
  const queryClient = useQueryClient()

  // Guard: only admins
  if (authUser && !authUser.isAdmin) {
    return (
      <div className="flex flex-col items-center justify-center min-h-[50vh] gap-3">
        <Shield className="size-12 text-muted-foreground/40" />
        <p className="text-muted-foreground text-sm">Admin access required</p>
      </div>
    )
  }

  // ── Queries ──

  const {
    data: users,
    isLoading,
    isError,
    error,
    refetch,
  } = useQuery<UserResponse[]>({
    queryKey: ["users"],
    queryFn: async () => {
      const { data } = await api.get<UserResponse[]>("/api/admin/users")
      return data
    },
  })

  // ── Dialogs state ──

  const [createOpen, setCreateOpen] = useState(false)
  const [createForm, setCreateForm] = useState<UserFormState>(emptyForm())

  // Token reveal state (after create)
  const [revealedToken, setRevealedToken] = useState<string | null>(null)
  const [revealedUsername, setRevealedUsername] = useState("")
  const [tokenCopied, setTokenCopied] = useState(false)
  const [tokenSaved, setTokenSaved] = useState(false)

  // Edit dialog
  const [editOpen, setEditOpen] = useState(false)
  const [editUser, setEditUser] = useState<UserResponse | null>(null)
  const [editForm, setEditForm] = useState<UserFormState>(emptyForm())

  // Disable confirmation
  const [disableUser, setDisableUser] = useState<UserResponse | null>(null)

  // ── Mutations ──

  const invalidate = () =>
    queryClient.invalidateQueries({ queryKey: ["users"] })

  const createMutation = useMutation({
    mutationFn: async (payload: CreateUserPayload) => {
      const { data } = await api.post<CreateUserResponse>("/api/admin/users", payload)
      return data
    },
  })

  const updateMutation = useMutation({
    mutationFn: async ({
      id,
      payload,
    }: {
      id: number
      payload: UpdateUserPayload
    }) => {
      const { data } = await api.put<UserResponse>(`/api/admin/users/${id}`, payload)
      return data
    },
  })

  const toggleMutation = useMutation({
    mutationFn: async ({ id, enabled }: { id: number; enabled: boolean }) => {
      const { data } = await api.put<UserResponse>(`/api/admin/users/${id}`, { enabled })
      return data
    },
    onSuccess: invalidate,
  })

  const deleteMutation = useMutation({
    mutationFn: async (id: number) => {
      await api.delete(`/api/admin/users/${id}`)
    },
    onSuccess: invalidate,
  })

  // ── Handlers ──

  const openCreate = useCallback(() => {
    setCreateForm(emptyForm())
    setCreateOpen(true)
  }, [])

  const submitCreate = useCallback(() => {
    const payload: CreateUserPayload = {
      username: createForm.username.trim(),
      allowed_providers: createForm.allowed_providers
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean),
      allowed_models: createForm.allowed_models
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean),
      daily_token_quota: Number(createForm.daily_token_quota) || 0,
      monthly_token_quota: Number(createForm.monthly_token_quota) || 0,
      command_permission_level: createForm.command_permission_level,
    }
    createMutation.mutate(payload, {
      onSuccess: (res) => {
        setRevealedToken(res.api_token)
        setRevealedUsername(res.user.username)
        setTokenCopied(false)
        setTokenSaved(false)
      },
      onError: () => {
        // error shown by side-effect via isError check
      },
    })
  }, [createForm, createMutation])

  const closeTokenCard = useCallback(() => {
    setRevealedToken(null)
    setRevealedUsername("")
    setCreateOpen(false)
    invalidate()
  }, [invalidate])

  const copyToken = useCallback(async () => {
    if (revealedToken) {
      await navigator.clipboard.writeText(revealedToken)
      setTokenCopied(true)
      setTimeout(() => setTokenCopied(false), 2500)
    }
  }, [revealedToken])

  const openEdit = useCallback((u: UserResponse) => {
    setEditUser(u)
    setEditForm(formFromUser(u))
    setEditOpen(true)
  }, [])

  const submitEdit = useCallback(() => {
    if (!editUser) return
    const payload: UpdateUserPayload = {
      allowed_providers: editForm.allowed_providers
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean),
      allowed_models: editForm.allowed_models
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean),
      daily_token_quota: Number(editForm.daily_token_quota) || 0,
      monthly_token_quota: Number(editForm.monthly_token_quota) || 0,
      command_permission_level: editForm.command_permission_level,
    }
    updateMutation.mutate(
      { id: editUser.id, payload },
      {
        onSuccess: () => {
          setEditOpen(false)
          setEditUser(null)
          invalidate()
        },
      },
    )
  }, [editUser, editForm, updateMutation, invalidate])

  const confirmDisable = useCallback(() => {
    if (!disableUser) return
    deleteMutation.mutate(disableUser.id, {
      onSuccess: () => {
        setDisableUser(null)
      },
    })
  }, [disableUser, deleteMutation])

  const toggleEnabled = useCallback(
    (u: UserResponse) => {
      toggleMutation.mutate({ id: u.id, enabled: !u.enabled })
    },
    [toggleMutation],
  )

  // ── Common form fields (create + edit) ──

  const userFormFields = (
    form: UserFormState,
    setForm: (f: UserFormState) => void,
    showUsername: boolean,
  ) => (
    <div className="flex flex-col gap-4">
      {showUsername && (
        <div className="space-y-1.5">
          <Label htmlFor="u-username">Username</Label>
          <Input
            id="u-username"
            placeholder="e.g. my-app"
            value={form.username}
            onChange={(e) => setForm({ ...form, username: e.target.value })}
          />
        </div>
      )}

      <div className="grid grid-cols-2 gap-4">
        <div className="space-y-1.5">
          <Label htmlFor="u-providers">Allowed Providers</Label>
          <Input
            id="u-providers"
            placeholder="anthropic, openai"
            value={form.allowed_providers}
            onChange={(e) => setForm({ ...form, allowed_providers: e.target.value })}
          />
          <p className="text-[10px] text-muted-foreground">Comma-separated</p>
        </div>
        <div className="space-y-1.5">
          <Label htmlFor="u-models">Allowed Models</Label>
          <Input
            id="u-models"
            placeholder="claude-3-sonnet, gpt-4o"
            value={form.allowed_models}
            onChange={(e) => setForm({ ...form, allowed_models: e.target.value })}
          />
          <p className="text-[10px] text-muted-foreground">Comma-separated</p>
        </div>
      </div>

      <div className="grid grid-cols-2 gap-4">
        <div className="space-y-1.5">
          <Label htmlFor="u-daily">Daily Token Quota</Label>
          <Input
            id="u-daily"
            type="number"
            min="0"
            value={form.daily_token_quota}
            onChange={(e) => setForm({ ...form, daily_token_quota: e.target.value })}
          />
        </div>
        <div className="space-y-1.5">
          <Label htmlFor="u-monthly">Monthly Token Quota</Label>
          <Input
            id="u-monthly"
            type="number"
            min="0"
            value={form.monthly_token_quota}
            onChange={(e) => setForm({ ...form, monthly_token_quota: e.target.value })}
          />
        </div>
      </div>

      <div className="space-y-1.5">
        <Label htmlFor="u-perm">Command Permission Level</Label>
        <Select
          value={String(form.command_permission_level)}
          onValueChange={(v) =>
            setForm({ ...form, command_permission_level: Number(v) })
          }
        >
          <SelectTrigger id="u-perm" className="w-full">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            {PERMISSION_LEVELS.map((p) => (
              <SelectItem key={p.value} value={String(p.value)}>
                {p.value} &mdash; {p.label}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        <p className="text-[10px] text-muted-foreground">0=LOW, 1=MEDIUM, 2=HIGH, 3=FULL</p>
      </div>
    </div>
  )

  // ── Token reveal card (after create) ──

  if (revealedToken) {
    return (
      <>
        {/* Show the token card overlaid; user must dismiss before seeing table */}
        <div className="mx-auto mt-12 max-w-lg">
          <Card className="border-emerald-200 bg-emerald-50/30 dark:border-emerald-800 dark:bg-emerald-950/20">
            <CardHeader>
              <CardTitle className="flex items-center gap-2 text-base">
                <CircleCheck className="size-5 text-emerald-500" />
                User Created — {revealedUsername}
              </CardTitle>
              <CardDescription>
                This API token is shown <strong>only once</strong>. Copy and store it securely.
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <div className="flex items-center gap-2">
                <Input
                  readOnly
                  value={revealedToken}
                  className="font-mono text-sm bg-background"
                />
                <Button
                  variant="outline"
                  size="icon"
                  onClick={copyToken}
                  className="shrink-0"
                  aria-label="Copy token"
                >
                  {tokenCopied ? (
                    <Check className="size-4 text-emerald-500" />
                  ) : (
                    <Copy className="size-4" />
                  )}
                </Button>
              </div>
              <Button
                variant={tokenSaved ? "default" : "outline"}
                className="w-full"
                onClick={() => {
                  if (!tokenSaved) setTokenSaved(true)
                  else closeTokenCard()
                }}
              >
                {tokenSaved
                  ? "Done — Return to User List"
                  : "I've saved this token securely"}
              </Button>
            </CardContent>
          </Card>
        </div>
      </>
    )
  }

  // ── Loading state ──

  if (isLoading) {
    return (
      <div className="space-y-4">
        <div className="flex items-center justify-between">
          <Skeleton className="h-8 w-32" />
          <Skeleton className="h-9 w-36" />
        </div>
        <div className="rounded-lg border">
          <Table>
            <TableHeader>
              <TableRow>
                {["Username", "API Token", "Models", "Daily Quota", "Permission", "Status", ""].map((_, i) => (
                  <TableHead key={i}><Skeleton className="h-4 w-16" /></TableHead>
                ))}
              </TableRow>
            </TableHeader>
            <TableBody>
              {Array.from({ length: 4 }).map((_, i) => (
                <TableRow key={i}>
                  <TableCell><Skeleton className="h-4 w-24" /></TableCell>
                  <TableCell><Skeleton className="h-4 w-36" /></TableCell>
                  <TableCell><Skeleton className="h-4 w-40" /></TableCell>
                  <TableCell><Skeleton className="h-4 w-20" /></TableCell>
                  <TableCell><Skeleton className="h-5 w-16 rounded-full" /></TableCell>
                  <TableCell><Skeleton className="h-5 w-16 rounded-full" /></TableCell>
                  <TableCell><Skeleton className="h-8 w-20" /></TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </div>
      </div>
    )
  }

  // ── Error state ──

  if (isError) {
    return (
      <div className="flex flex-col items-center justify-center min-h-[50vh] gap-4">
        <AlertCircle className="size-10 text-destructive/60" />
        <div className="text-center space-y-1">
          <p className="font-medium">Failed to load users</p>
          <p className="text-sm text-muted-foreground">
            {error instanceof Error ? error.message : "An unexpected error occurred"}
          </p>
        </div>
        <Button variant="outline" onClick={() => refetch()}>
          Try Again
        </Button>
      </div>
    )
  }

  // ── Empty state ──

  if (!users || users.length === 0) {
    return (
      <div className="space-y-4">
        <div className="flex items-center justify-between">
          <h2 className="text-lg font-semibold">Users</h2>
          <Button onClick={openCreate} size="sm">
            <Plus className="size-4" />
            Create User
          </Button>
        </div>
        <div className="flex flex-col items-center justify-center min-h-[40vh] gap-3 rounded-lg border border-dashed">
          <UsersIcon className="size-10 text-muted-foreground/40" />
          <p className="text-muted-foreground text-sm">No users created yet</p>
          <Button variant="outline" size="sm" onClick={openCreate}>
            <Plus className="size-4" />
            Create your first user
          </Button>
        </div>

        {/* Dialogs still needed in empty state */}
        <CreateDialog
          open={createOpen}
          onOpenChange={setCreateOpen}
          form={createForm}
          setForm={setCreateForm}
          onSubmit={submitCreate}
          isPending={createMutation.isPending}
          error={createMutation.error}
        />
      </div>
    )
  }

  // ── Main table view ──

  return (
    <div className="space-y-4">
      {/* Header */}
      <div className="flex items-center justify-between">
        <h2 className="text-lg font-semibold">Users</h2>
        <Button onClick={openCreate} size="sm">
          <Plus className="size-4" />
          Create User
        </Button>
      </div>

      {/* Table */}
      <div className="rounded-lg border">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>Username</TableHead>
              <TableHead>API Token</TableHead>
              <TableHead className="hidden md:table-cell">Allowed Models</TableHead>
              <TableHead className="hidden lg:table-cell">Daily Quota</TableHead>
              <TableHead>Permission</TableHead>
              <TableHead>Status</TableHead>
              <TableHead className="w-[100px]">Actions</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {users.map((u) => (
              <TableRow key={u.id} className={cn(!u.enabled && "opacity-50")}>
                <TableCell className="font-medium">{u.username}</TableCell>
                <TableCell>
                  <code className="text-xs bg-muted px-1.5 py-0.5 rounded font-mono">
                    {u.masked_api_token}
                  </code>
                </TableCell>
                <TableCell className="hidden md:table-cell text-muted-foreground text-sm max-w-[200px] truncate">
                  {u.allowed_models.length > 0
                    ? u.allowed_models.join(", ")
                    : <span className="text-muted-foreground/50 italic">All models</span>}
                </TableCell>
                <TableCell className="hidden lg:table-cell tabular-nums">
                  {u.daily_token_quota.toLocaleString()}
                </TableCell>
                <TableCell>{permBadge(u.command_permission_level)}</TableCell>
                <TableCell>{statusBadge(u.enabled)}</TableCell>
                <TableCell>
                  <div className="flex items-center gap-1">
                    <Button
                      variant="ghost"
                      size="icon-xs"
                      onClick={() => openEdit(u)}
                      aria-label={`Edit ${u.username}`}
                    >
                      <Pencil className="size-3" />
                    </Button>
                    {u.enabled ? (
                      <Button
                        variant="ghost"
                        size="icon-xs"
                        onClick={() => setDisableUser(u)}
                        aria-label={`Disable ${u.username}`}
                      >
                        <Ban className="size-3" />
                      </Button>
                    ) : (
                      <Button
                        variant="ghost"
                        size="icon-xs"
                        onClick={() => toggleEnabled(u)}
                        aria-label={`Enable ${u.username}`}
                      >
                        <CircleCheck className="size-3 text-emerald-500" />
                      </Button>
                    )}
                  </div>
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </div>

      {/* ── Dialogs ── */}

      {/* Create dialog */}
      <CreateDialog
        open={createOpen}
        onOpenChange={setCreateOpen}
        form={createForm}
        setForm={setCreateForm}
        onSubmit={submitCreate}
        isPending={createMutation.isPending}
        error={createMutation.error}
      />

      {/* Edit dialog */}
      <Dialog open={editOpen} onOpenChange={setEditOpen}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>Edit User — {editUser?.username}</DialogTitle>
            <DialogDescription>Update quotas, permissions, and allowed models.</DialogDescription>
          </DialogHeader>

          {userFormFields(editForm, setEditForm, false)}

          {updateMutation.isError && (
            <p className="text-sm text-destructive">
              {updateMutation.error instanceof Error
                ? updateMutation.error.message
                : "Failed to update user"}
            </p>
          )}

          <DialogFooter>
            <Button variant="outline" onClick={() => setEditOpen(false)}>
              Cancel
            </Button>
            <Button onClick={submitEdit} disabled={updateMutation.isPending}>
              {updateMutation.isPending ? "Saving..." : "Save Changes"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* Disable confirmation */}
      <AlertDialog
        open={disableUser !== null}
        onOpenChange={(open) => {
          if (!open) setDisableUser(null)
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Disable {disableUser?.username}?</AlertDialogTitle>
            <AlertDialogDescription>
              This will immediately revoke API access for this user. Their API token
              will be invalidated. You can re-enable the user later.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
              onClick={confirmDisable}
            >
              {deleteMutation.isPending ? "Disabling..." : "Disable User"}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  )
}

// ── Create dialog sub-component ──

function CreateDialog({
  open,
  onOpenChange,
  form,
  setForm,
  onSubmit,
  isPending,
  error,
}: {
  open: boolean
  onOpenChange: (v: boolean) => void
  form: UserFormState
  setForm: (f: UserFormState) => void
  onSubmit: () => void
  isPending: boolean
  error: Error | null
}) {
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle>Create API User</DialogTitle>
          <DialogDescription>
            Generate an API token for programmatic access.
            The token will only be shown once.
          </DialogDescription>
        </DialogHeader>

        <div className="flex flex-col gap-4">
          <div className="space-y-1.5">
            <Label htmlFor="cu-username">Username</Label>
            <Input
              id="cu-username"
              placeholder="e.g. my-app"
              value={form.username}
              onChange={(e) => setForm({ ...form, username: e.target.value })}
            />
          </div>

          <div className="grid grid-cols-2 gap-4">
            <div className="space-y-1.5">
              <Label htmlFor="cu-providers">Allowed Providers</Label>
              <Input
                id="cu-providers"
                placeholder="anthropic, openai"
                value={form.allowed_providers}
                onChange={(e) => setForm({ ...form, allowed_providers: e.target.value })}
              />
              <p className="text-[10px] text-muted-foreground">Comma-separated</p>
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="cu-models">Allowed Models</Label>
              <Input
                id="cu-models"
                placeholder="claude-3-sonnet, gpt-4o"
                value={form.allowed_models}
                onChange={(e) => setForm({ ...form, allowed_models: e.target.value })}
              />
              <p className="text-[10px] text-muted-foreground">Comma-separated</p>
            </div>
          </div>

          <div className="grid grid-cols-2 gap-4">
            <div className="space-y-1.5">
              <Label htmlFor="cu-daily">Daily Token Quota</Label>
              <Input
                id="cu-daily"
                type="number"
                min="0"
                value={form.daily_token_quota}
                onChange={(e) => setForm({ ...form, daily_token_quota: e.target.value })}
              />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="cu-monthly">Monthly Token Quota</Label>
              <Input
                id="cu-monthly"
                type="number"
                min="0"
                value={form.monthly_token_quota}
                onChange={(e) => setForm({ ...form, monthly_token_quota: e.target.value })}
              />
            </div>
          </div>

          <div className="space-y-1.5">
            <Label htmlFor="cu-perm">Command Permission Level</Label>
            <Select
              value={String(form.command_permission_level)}
              onValueChange={(v) =>
                setForm({ ...form, command_permission_level: Number(v) })
              }
            >
              <SelectTrigger id="cu-perm" className="w-full">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {PERMISSION_LEVELS.map((p) => (
                  <SelectItem key={p.value} value={String(p.value)}>
                    {p.value} &mdash; {p.label}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
            <p className="text-[10px] text-muted-foreground">0=LOW, 1=MEDIUM, 2=HIGH, 3=FULL</p>
          </div>
        </div>

        {error && (
          <p className="text-sm text-destructive">
            {error instanceof Error ? error.message : "Failed to create user"}
          </p>
        )}

        <DialogFooter>
          <Button variant="outline" onClick={() => onOpenChange(false)}>
            Cancel
          </Button>
          <Button onClick={onSubmit} disabled={isPending || !form.username.trim()}>
            {isPending ? "Creating..." : "Create User"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
