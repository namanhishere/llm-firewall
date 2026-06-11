import { useState } from "react"
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query"
import { Loader2, SearchX, AlertCircle } from "lucide-react"
import api from "@/lib/api"
import { cn } from "@/lib/utils"
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table"
import { Button } from "@/components/ui/button"
import { Badge } from "@/components/ui/badge"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { Skeleton } from "@/components/ui/skeleton"
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select"
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

type RiskLevel = "LOW" | "MEDIUM" | "HIGH" | "BLOCK"
type ApprovalStatus = "pending" | "approved" | "rejected"

interface ApprovalEntry {
  id: string
  timestamp: string
  user: string
  command_text: string
  risk_level: RiskLevel
  status: ApprovalStatus
}

interface ApprovalsResponse {
  approvals: ApprovalEntry[]
  total: number
}

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

const RISK_BADGE_CLASSES: Record<RiskLevel, string> = {
  LOW: "bg-green-100 text-green-800 dark:bg-green-900/30 dark:text-green-400",
  MEDIUM: "bg-yellow-100 text-yellow-800 dark:bg-yellow-900/30 dark:text-yellow-400",
  HIGH: "bg-orange-100 text-orange-800 dark:bg-orange-900/30 dark:text-orange-400",
  BLOCK: "bg-red-100 text-red-800 dark:bg-red-900/30 dark:text-red-400",
}

const STATUS_BADGE_CLASSES: Record<ApprovalStatus, string> = {
  pending: "bg-blue-100 text-blue-800 dark:bg-blue-900/30 dark:text-blue-400",
  approved: "bg-green-100 text-green-800 dark:bg-green-900/30 dark:text-green-400",
  rejected: "bg-red-100 text-red-800 dark:bg-red-900/30 dark:text-red-400",
}

const STATUS_FILTER_OPTIONS = [
  { value: "all", label: "All" },
  { value: "pending", label: "Pending" },
  { value: "approved", label: "Approved" },
  { value: "rejected", label: "Rejected" },
]

const COMMAND_TRUNCATE_LENGTH = 50

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function formatTimestamp(ts: string): string {
  try {
    const d = new Date(ts)
    return d.toLocaleString()
  } catch {
    return ts
  }
}

// ---------------------------------------------------------------------------
// Component
// ---------------------------------------------------------------------------

export default function ApprovalsPage() {
  const queryClient = useQueryClient()
  const [statusFilter, setStatusFilter] = useState("all")
  const [expandedCommands, setExpandedCommands] = useState<Set<string>>(new Set())
  const [actionLoading, setActionLoading] = useState<Set<string>>(new Set())

  // Ban Pattern dialog state
  const [banDialogOpen, setBanDialogOpen] = useState(false)
  const [banPattern, setBanPattern] = useState("")
  const [banAction, setBanAction] = useState("block")

  // ------------------------------------------------------------------
  // Queries
  // ------------------------------------------------------------------

  const {
    data,
    isLoading,
    isError,
    error,
    isFetching,
  } = useQuery<ApprovalsResponse>({
    queryKey: ["approvals", statusFilter],
    queryFn: async () => {
      const params: Record<string, string> = {}
      if (statusFilter !== "all") params.status = statusFilter
      const res = await api.get<ApprovalsResponse>("/api/admin/approvals", { params })
      return res.data
    },
    refetchInterval: 15_000,
  })

  // ------------------------------------------------------------------
  // Mutations
  // ------------------------------------------------------------------

  const approveMutation = useMutation({
    mutationFn: async (id: string) => {
      await api.post(`/api/admin/approvals/${id}/approve`)
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["approvals"] })
    },
  })

  const rejectMutation = useMutation({
    mutationFn: async (id: string) => {
      await api.post(`/api/admin/approvals/${id}/reject`)
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["approvals"] })
    },
  })

  const banPatternMutation = useMutation({
    mutationFn: async (payload: { pattern: string; action: string }) => {
      await api.post("/api/admin/approvals/patterns", payload)
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["approvals"] })
      setBanDialogOpen(false)
      setBanPattern("")
      setBanAction("block")
    },
  })

  // ------------------------------------------------------------------
  // Handlers
  // ------------------------------------------------------------------

  async function handleApprove(id: string) {
    setActionLoading((prev) => new Set(prev).add(id))
    try {
      await approveMutation.mutateAsync(id)
    } finally {
      setActionLoading((prev) => {
        const next = new Set(prev)
        next.delete(id)
        return next
      })
    }
  }

  async function handleReject(id: string) {
    setActionLoading((prev) => new Set(prev).add(id))
    try {
      await rejectMutation.mutateAsync(id)
    } finally {
      setActionLoading((prev) => {
        const next = new Set(prev)
        next.delete(id)
        return next
      })
    }
  }

  function toggleCommand(id: string) {
    setExpandedCommands((prev) => {
      const next = new Set(prev)
      if (next.has(id)) next.delete(id)
      else next.add(id)
      return next
    })
  }

  function handleBanPatternSubmit(e: React.FormEvent) {
    e.preventDefault()
    if (!banPattern.trim()) return
    banPatternMutation.mutate({ pattern: banPattern.trim(), action: banAction })
  }

  // ------------------------------------------------------------------
  // Render
  // ------------------------------------------------------------------

  return (
    <div className="space-y-4">
      {/* Toolbar */}
      <div className="flex flex-wrap items-end justify-between gap-3 rounded-lg border bg-card p-4">
        <div className="flex items-end gap-3">
          {/* Status filter */}
          <div className="flex flex-col gap-1.5">
            <label className="text-xs font-medium text-muted-foreground">Status</label>
            <Select value={statusFilter} onValueChange={setStatusFilter}>
              <SelectTrigger className="w-[140px]">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {STATUS_FILTER_OPTIONS.map((opt) => (
                  <SelectItem key={opt.value} value={opt.value}>
                    {opt.label}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>

          {/* Auto-refresh indicator */}
          {isFetching && !isLoading && (
            <div className="flex items-center gap-1.5 self-end pb-0.5">
              <Loader2 className="size-4 animate-spin text-muted-foreground" />
              <span className="text-xs text-muted-foreground">Refreshing…</span>
            </div>
          )}
        </div>

        {/* Total count */}
        {data && (
          <p className="text-xs text-muted-foreground self-end pb-0.5">
            {data.total} approval{data.total !== 1 ? "s" : ""}
          </p>
        )}
      </div>

      {/* Loading state */}
      {isLoading && (
        <div className="rounded-lg border">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Timestamp</TableHead>
                <TableHead>User</TableHead>
                <TableHead>Command</TableHead>
                <TableHead>Risk Level</TableHead>
                <TableHead>Status</TableHead>
                <TableHead className="w-[200px]">Actions</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {Array.from({ length: 5 }).map((_, i) => (
                <TableRow key={`skel-${i}`}>
                  <TableCell><Skeleton className="h-4 w-36" /></TableCell>
                  <TableCell><Skeleton className="h-4 w-24" /></TableCell>
                  <TableCell><Skeleton className="h-4 w-40" /></TableCell>
                  <TableCell><Skeleton className="h-5 w-16 rounded-full" /></TableCell>
                  <TableCell><Skeleton className="h-5 w-20 rounded-full" /></TableCell>
                  <TableCell><Skeleton className="h-8 w-40" /></TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </div>
      )}

      {/* Error state */}
      {isError && !isLoading && (
        <div className="flex flex-col items-center justify-center gap-3 rounded-lg border bg-card py-16 text-center">
          <AlertCircle className="size-8 text-destructive" />
          <div>
            <p className="text-sm font-medium text-destructive">Failed to load approvals</p>
            <p className="mt-1 text-xs text-muted-foreground">
              {error instanceof Error ? error.message : "An unexpected error occurred"}
            </p>
          </div>
        </div>
      )}

      {/* Empty state */}
      {!isLoading && !isError && data && data.approvals.length === 0 && (
        <div className="flex flex-col items-center justify-center gap-3 rounded-lg border bg-card py-16 text-center">
          <SearchX className="size-8 text-muted-foreground" />
          <div>
            <p className="text-sm font-medium">No approvals found</p>
            <p className="mt-1 text-xs text-muted-foreground">
              {statusFilter === "all"
                ? "No command approval requests have been logged yet"
                : `No ${statusFilter} approval requests`}
            </p>
          </div>
        </div>
      )}

      {/* Data table */}
      {!isLoading && !isError && data && data.approvals.length > 0 && (
        <div className="rounded-lg border">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead className="w-[180px]">Timestamp</TableHead>
                <TableHead>User</TableHead>
                <TableHead>Command</TableHead>
                <TableHead>Risk Level</TableHead>
                <TableHead>Status</TableHead>
                <TableHead className="w-[220px]">Actions</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {data.approvals.map((entry) => {
                const isExpanded = expandedCommands.has(entry.id)
                const isLoadingAction = actionLoading.has(entry.id)
                const isPending = entry.status === "pending"
                const needsTruncate = entry.command_text.length > COMMAND_TRUNCATE_LENGTH

                return (
                  <TableRow key={entry.id}>
                    <TableCell className="text-xs text-muted-foreground whitespace-nowrap">
                      {formatTimestamp(entry.timestamp)}
                    </TableCell>
                    <TableCell className="font-medium whitespace-nowrap">
                      {entry.user}
                    </TableCell>
                    <TableCell className="max-w-[300px]">
                      <button
                        type="button"
                        onClick={() => needsTruncate && toggleCommand(entry.id)}
                        className={cn(
                          "text-left font-mono text-xs leading-relaxed whitespace-pre-wrap break-all",
                          needsTruncate && "cursor-pointer hover:text-foreground/80 transition-colors",
                          !needsTruncate && "cursor-default",
                        )}
                        title={needsTruncate ? (isExpanded ? "Click to collapse" : "Click to expand") : undefined}
                      >
                        {needsTruncate && !isExpanded
                          ? entry.command_text.slice(0, COMMAND_TRUNCATE_LENGTH) + "…"
                          : entry.command_text}
                      </button>
                    </TableCell>
                    <TableCell>
                      <Badge className={cn("font-semibold", RISK_BADGE_CLASSES[entry.risk_level])}>
                        {entry.risk_level}
                      </Badge>
                    </TableCell>
                    <TableCell>
                      <Badge className={cn("capitalize", STATUS_BADGE_CLASSES[entry.status])}>
                        {entry.status}
                      </Badge>
                    </TableCell>
                    <TableCell>
                      <div className="flex items-center gap-1.5">
                        {isPending ? (
                          <>
                            <Button
                              variant="default"
                              size="xs"
                              className="bg-green-600 hover:bg-green-700 text-white"
                              onClick={() => handleApprove(entry.id)}
                              disabled={isLoadingAction}
                            >
                              {isLoadingAction && approveMutation.isPending ? (
                                <Loader2 className="size-3 animate-spin" />
                              ) : null}
                              Approve
                            </Button>
                            <Button
                              variant="destructive"
                              size="xs"
                              onClick={() => handleReject(entry.id)}
                              disabled={isLoadingAction}
                            >
                              {isLoadingAction && rejectMutation.isPending ? (
                                <Loader2 className="size-3 animate-spin" />
                              ) : null}
                              Reject
                            </Button>
                          </>
                        ) : (
                          <span className="text-xs text-muted-foreground italic">
                            {entry.status === "approved" ? "Approved" : "Rejected"}
                          </span>
                        )}
                        <Button
                          variant="outline"
                          size="xs"
                          onClick={() => setBanDialogOpen(true)}
                        >
                          Ban Pattern
                        </Button>
                      </div>
                    </TableCell>
                  </TableRow>
                )
              })}
            </TableBody>
          </Table>
        </div>
      )}

      {/* Ban Pattern Dialog */}
      <Dialog open={banDialogOpen} onOpenChange={setBanDialogOpen}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>Ban Command Pattern</DialogTitle>
            <DialogDescription>
              Create a rule to automatically block or approve matching commands.
            </DialogDescription>
          </DialogHeader>

          <form onSubmit={handleBanPatternSubmit} className="space-y-4">
            <div className="space-y-2">
              <Label htmlFor="ban-pattern">Pattern</Label>
              <Input
                id="ban-pattern"
                placeholder='e.g. "git push *"'
                value={banPattern}
                onChange={(e) => setBanPattern(e.target.value)}
                required
              />
              <p className="text-xs text-muted-foreground">
                Use <code className="rounded bg-muted px-1 py-0.5 text-[0.7rem]">*</code> as a wildcard to match any text.
              </p>
            </div>

            <div className="space-y-2">
              <Label>Action</Label>
              <Select value={banAction} onValueChange={setBanAction}>
                <SelectTrigger className="w-full">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="block">Block (auto-reject)</SelectItem>
                  <SelectItem value="approve">Approve (auto-approve)</SelectItem>
                </SelectContent>
              </Select>
            </div>

            <DialogFooter>
              <Button
                type="button"
                variant="outline"
                onClick={() => setBanDialogOpen(false)}
              >
                Cancel
              </Button>
              <Button
                type="submit"
                disabled={!banPattern.trim() || banPatternMutation.isPending}
              >
                {banPatternMutation.isPending && (
                  <Loader2 className="size-4 animate-spin" />
                )}
                Save Pattern
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>
    </div>
  )
}
