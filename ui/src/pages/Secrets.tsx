import { useState } from "react"
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query"
import { ShieldAlert, Key, Plus, RotateCw, Trash2 } from "lucide-react"
import api from "@/lib/api"
import { cn } from "@/lib/utils"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { Badge } from "@/components/ui/badge"
import { Skeleton } from "@/components/ui/skeleton"
import { Card, CardContent } from "@/components/ui/card"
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
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog"

// ---- Types ----

interface AliasInfo {
  name: string
  masked: string
  enabled: boolean
}

interface ListResponse {
  aliases: AliasInfo[]
}

interface SecretResponse {
  alias: string
  masked: string
  message: string
}

// ---- API functions ----

function fetchSecrets(): Promise<ListResponse> {
  return api.get("/api/admin/secrets").then((r) => r.data)
}

function createSecret(data: {
  alias: string
  value: string
  public_key: string
}): Promise<SecretResponse> {
  return api.post("/api/admin/secrets", data).then((r) => r.data)
}

function rotateSecret(data: {
  alias: string
  value: string
}): Promise<SecretResponse> {
  return api
    .put(`/api/admin/secrets/${encodeURIComponent(data.alias)}/rotate`, {
      value: data.value,
    })
    .then((r) => r.data)
}

function deleteSecret(alias: string): Promise<{ alias: string; message: string }> {
  return api
    .delete(`/api/admin/secrets/${encodeURIComponent(alias)}`)
    .then((r) => r.data)
}

// ---- Success banner ----

function SuccessBanner({
  message,
  onDismiss,
}: {
  message: string
  onDismiss: () => void
}) {
  return (
    <div className="flex items-center gap-3 rounded-lg border border-green-200 bg-green-50 px-4 py-3 text-sm text-green-800 dark:border-green-800 dark:bg-green-950 dark:text-green-300">
      <Key className="size-4 shrink-0" />
      <span className="flex-1">{message}</span>
      <button
        onClick={onDismiss}
        className="ml-auto shrink-0 text-green-600 hover:text-green-800 dark:text-green-400 dark:hover:text-green-200"
        aria-label="Dismiss"
      >
        &times;
      </button>
    </div>
  )
}

// ---- Empty state ----

function EmptyState({ onAdd }: { onAdd: () => void }) {
  return (
    <Card className="border-dashed">
      <CardContent className="flex flex-col items-center justify-center gap-4 py-16">
        <div className="rounded-full bg-muted p-4">
          <ShieldAlert className="size-8 text-muted-foreground" />
        </div>
        <div className="text-center space-y-1">
          <p className="text-lg font-semibold">No secret aliases</p>
          <p className="text-sm text-muted-foreground max-w-sm">
            Create an alias to securely store and manage API keys. Once saved, the
            raw secret can never be viewed again.
          </p>
        </div>
        <Button onClick={onAdd}>
          <Plus className="size-4" />
          Create Alias
        </Button>
      </CardContent>
    </Card>
  )
}

// ---- Loading skeleton ----

function TableSkeleton() {
  return (
    <div className="space-y-3">
      <Skeleton className="h-10 w-full" />
      <Skeleton className="h-12 w-full" />
      <Skeleton className="h-12 w-full" />
      <Skeleton className="h-12 w-full" />
    </div>
  )
}

// ---- Error state ----

function ErrorState({ message, onRetry }: { message: string; onRetry: () => void }) {
  return (
    <Card className="border-destructive/50">
      <CardContent className="flex flex-col items-center justify-center gap-4 py-16">
        <div className="rounded-full bg-destructive/10 p-4">
          <ShieldAlert className="size-8 text-destructive" />
        </div>
        <div className="text-center space-y-1">
          <p className="text-lg font-semibold">Failed to load secrets</p>
          <p className="text-sm text-muted-foreground max-w-sm">{message}</p>
        </div>
        <Button variant="outline" onClick={onRetry}>
          Retry
        </Button>
      </CardContent>
    </Card>
  )
}

// ---- WARNING_TEXT constant ----

const WARNING_TEXT =
  "The secret value will never be displayed again. Save it securely before closing."

// ---- Create Dialog ----

function CreateDialog({
  open,
  onOpenChange,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
}) {
  const queryClient = useQueryClient()
  const [alias, setAlias] = useState("")
  const [value, setValue] = useState("")
  const [publicKey, setPublicKey] = useState("")
  const [successMsg, setSuccessMsg] = useState("")

  const mutation = useMutation({
    mutationFn: createSecret,
    onSuccess: (data) => {
      queryClient.invalidateQueries({ queryKey: ["secrets"] })
      setSuccessMsg(data.message)
      setAlias("")
      setValue("")
      setPublicKey("")
      setTimeout(() => setSuccessMsg(""), 4000)
    },
  })

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault()
    mutation.mutate({ alias: alias.trim(), value: value.trim(), public_key: publicKey.trim() })
  }

  const handleClose = () => {
    if (mutation.isPending) return
    setAlias("")
    setValue("")
    setPublicKey("")
    setSuccessMsg("")
    mutation.reset()
    onOpenChange(false)
  }

  return (
    <Dialog open={open} onOpenChange={handleClose}>
      <DialogContent className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle>Create Secret Alias</DialogTitle>
          <DialogDescription>
            Register a new secret alias. The raw value is encrypted and can never
            be retrieved.
          </DialogDescription>
        </DialogHeader>

        <form onSubmit={handleSubmit} className="space-y-4">
          <div className="space-y-2">
            <Label htmlFor="create-alias">Alias Name</Label>
            <Input
              id="create-alias"
              placeholder="e.g. openai_main"
              value={alias}
              onChange={(e) => setAlias(e.target.value)}
              required
              disabled={mutation.isPending}
            />
          </div>

          <div className="space-y-2">
            <Label htmlFor="create-value">Secret Value</Label>
            <Input
              id="create-value"
              type="password"
              placeholder="Paste your API key or secret"
              value={value}
              onChange={(e) => setValue(e.target.value)}
              required
              disabled={mutation.isPending}
            />
          </div>

          <div className="space-y-2">
            <Label htmlFor="create-pubkey">Age Public Key</Label>
            <Input
              id="create-pubkey"
              placeholder="age1..."
              value={publicKey}
              onChange={(e) => setPublicKey(e.target.value)}
              required
              disabled={mutation.isPending}
            />
          </div>

          {/* Warning */}
          <div className="rounded-lg border border-amber-200 bg-amber-50 px-3 py-2 text-xs text-amber-800 dark:border-amber-800 dark:bg-amber-950 dark:text-amber-300">
            <ShieldAlert className="inline size-3 mr-1.5 -mt-0.5" />
            {WARNING_TEXT}
          </div>

          {/* API error */}
          {mutation.isError && (
            <p className="text-sm text-destructive">
              {(mutation.error as Error)?.message ?? "Failed to create secret."}
            </p>
          )}

          {/* Inline success after creation */}
          {successMsg && (
            <SuccessBanner message={successMsg} onDismiss={() => setSuccessMsg("")} />
          )}

          <DialogFooter>
            <Button
              type="button"
              variant="outline"
              onClick={handleClose}
              disabled={mutation.isPending}
            >
              Cancel
            </Button>
            <Button type="submit" disabled={mutation.isPending}>
              {mutation.isPending ? "Creating..." : "Create Alias"}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}

// ---- Rotate Dialog ----

function RotateDialog({
  open,
  onOpenChange,
  alias,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  alias: string
}) {
  const queryClient = useQueryClient()
  const [value, setValue] = useState("")
  const [successMsg, setSuccessMsg] = useState("")

  const mutation = useMutation({
    mutationFn: rotateSecret,
    onSuccess: (data) => {
      queryClient.invalidateQueries({ queryKey: ["secrets"] })
      setSuccessMsg(data.message)
      setValue("")
      setTimeout(() => setSuccessMsg(""), 4000)
    },
  })

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault()
    mutation.mutate({ alias, value: value.trim() })
  }

  const handleClose = () => {
    if (mutation.isPending) return
    setValue("")
    setSuccessMsg("")
    mutation.reset()
    onOpenChange(false)
  }

  return (
    <Dialog open={open} onOpenChange={handleClose}>
      <DialogContent className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle>Rotate Secret: {alias}</DialogTitle>
          <DialogDescription>
            Replace the current secret value with a new one. The old value will be
            permanently destroyed.
          </DialogDescription>
        </DialogHeader>

        <form onSubmit={handleSubmit} className="space-y-4">
          <div className="space-y-2">
            <Label htmlFor="rotate-value">New Secret Value</Label>
            <Input
              id="rotate-value"
              type="password"
              placeholder="Paste the new API key or secret"
              value={value}
              onChange={(e) => setValue(e.target.value)}
              required
              disabled={mutation.isPending}
            />
          </div>

          {/* Warning */}
          <div className="rounded-lg border border-amber-200 bg-amber-50 px-3 py-2 text-xs text-amber-800 dark:border-amber-800 dark:bg-amber-950 dark:text-amber-300">
            <ShieldAlert className="inline size-3 mr-1.5 -mt-0.5" />
            {WARNING_TEXT}
          </div>

          {mutation.isError && (
            <p className="text-sm text-destructive">
              {(mutation.error as Error)?.message ?? "Failed to rotate secret."}
            </p>
          )}

          {successMsg && (
            <SuccessBanner message={successMsg} onDismiss={() => setSuccessMsg("")} />
          )}

          <DialogFooter>
            <Button
              type="button"
              variant="outline"
              onClick={handleClose}
              disabled={mutation.isPending}
            >
              Cancel
            </Button>
            <Button type="submit" disabled={mutation.isPending}>
              {mutation.isPending ? "Rotating..." : "Rotate"}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}

// ---- Delete (Disable) AlertDialog ----

function DeleteDialog({
  open,
  onOpenChange,
  alias,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  alias: string
}) {
  const queryClient = useQueryClient()

  const mutation = useMutation({
    mutationFn: () => deleteSecret(alias),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["secrets"] })
      onOpenChange(false)
    },
  })

  return (
    <AlertDialog open={open} onOpenChange={onOpenChange}>
      <AlertDialogContent>
        <AlertDialogHeader>
          <AlertDialogTitle>Delete Secret Alias</AlertDialogTitle>
          <AlertDialogDescription>
            Are you sure you want to delete{" "}
            <span className="font-semibold text-foreground">{alias}</span>?
            This will permanently remove the alias. The encrypted key will be
            destroyed and cannot be recovered.
          </AlertDialogDescription>
        </AlertDialogHeader>

        {mutation.isError && (
          <p className="text-sm text-destructive">
            {(mutation.error as Error)?.message ?? "Failed to delete alias."}
          </p>
        )}

        <AlertDialogFooter>
          <AlertDialogCancel disabled={mutation.isPending}>Cancel</AlertDialogCancel>
          <AlertDialogAction
            variant="destructive"
            disabled={mutation.isPending}
            onClick={(e) => {
              e.preventDefault()
              mutation.mutate()
            }}
          >
            {mutation.isPending ? "Deleting..." : "Delete"}
          </AlertDialogAction>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  )
}

// ---- Main page component ----

export default function SecretsPage() {
  const [createOpen, setCreateOpen] = useState(false)
  const [rotateAlias, setRotateAlias] = useState<string | null>(null)
  const [deleteAlias, setDeleteAlias] = useState<string | null>(null)

  const {
    data,
    isLoading,
    isError,
    error,
    refetch,
  } = useQuery<ListResponse>({
    queryKey: ["secrets"],
    queryFn: fetchSecrets,
  })

  const aliases = data?.aliases ?? []

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div>
          <p className="text-sm text-muted-foreground">
            Manage encrypted API key aliases. Once saved, raw secret values can
            never be viewed or retrieved.
          </p>
        </div>
        <Button onClick={() => setCreateOpen(true)}>
          <Plus className="size-4" />
          Create Alias
        </Button>
      </div>

      {/* Loading */}
      {isLoading && <TableSkeleton />}

      {/* Error */}
      {isError && !isLoading && (
        <ErrorState
          message={(error as Error)?.message ?? "An unknown error occurred."}
          onRetry={() => refetch()}
        />
      )}

      {/* Empty */}
      {!isLoading && !isError && aliases.length === 0 && (
        <EmptyState onAdd={() => setCreateOpen(true)} />
      )}

      {/* Data table */}
      {!isLoading && !isError && aliases.length > 0 && (
        <Card>
          <div className="relative w-full overflow-x-auto">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Alias Name</TableHead>
                  <TableHead>Masked Value</TableHead>
                  <TableHead>Created</TableHead>
                  <TableHead>Last Rotated</TableHead>
                  <TableHead>Status</TableHead>
                  <TableHead className="text-right">Actions</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {aliases.map((alias) => (
                  <TableRow key={alias.name}>
                    <TableCell className="font-mono text-sm font-medium">
                      {alias.name}
                    </TableCell>
                    <TableCell>
                      <code className="rounded bg-muted px-1.5 py-0.5 text-xs font-mono text-muted-foreground">
                        {alias.masked}
                      </code>
                    </TableCell>
                    <TableCell className="text-sm text-muted-foreground">
                      &mdash;
                    </TableCell>
                    <TableCell className="text-sm text-muted-foreground">
                      &mdash;
                    </TableCell>
                    <TableCell>
                      <Badge
                        variant={alias.enabled ? "default" : "secondary"}
                        className={cn(
                          alias.enabled
                            ? "bg-green-100 text-green-800 hover:bg-green-100 dark:bg-green-900/30 dark:text-green-400"
                            : "bg-muted text-muted-foreground",
                        )}
                      >
                        {alias.enabled ? "Enabled" : "Disabled"}
                      </Badge>
                    </TableCell>
                    <TableCell className="text-right">
                      <div className="flex items-center justify-end gap-1">
                        <Button
                          variant="ghost"
                          size="icon-sm"
                          onClick={() => setRotateAlias(alias.name)}
                          aria-label={`Rotate ${alias.name}`}
                          title="Rotate secret"
                        >
                          <RotateCw className="size-4" />
                        </Button>
                        <Button
                          variant="ghost"
                          size="icon-sm"
                          onClick={() => setDeleteAlias(alias.name)}
                          aria-label={`Delete ${alias.name}`}
                          title="Delete alias"
                          className="text-destructive hover:text-destructive"
                        >
                          <Trash2 className="size-4" />
                        </Button>
                      </div>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </div>
        </Card>
      )}

      {/* Dialogs */}
      <CreateDialog open={createOpen} onOpenChange={setCreateOpen} />

      {rotateAlias !== null && (
        <RotateDialog
          open={true}
          onOpenChange={(open) => {
            if (!open) setRotateAlias(null)
          }}
          alias={rotateAlias}
        />
      )}

      {deleteAlias !== null && (
        <DeleteDialog
          open={true}
          onOpenChange={(open) => {
            if (!open) setDeleteAlias(null)
          }}
          alias={deleteAlias}
        />
      )}
    </div>
  )
}
