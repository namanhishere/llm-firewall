import { useState, useEffect, useCallback } from "react"
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query"
import { Loader2, SearchX, AlertCircle, Clock, CheckCircle2, XCircle, Timer } from "lucide-react"
import { listApprovals, approveApproval, rejectApproval } from "@/lib/api"
import type { ApprovalEntry, ApprovalStatus } from "@/lib/api"
import { cn } from "@/lib/utils"
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card"
import { Button } from "@/components/ui/button"
import { Badge } from "@/components/ui/badge"
import { Skeleton } from "@/components/ui/skeleton"
import { Textarea } from "@/components/ui/textarea"
import { Label } from "@/components/ui/label"
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"

const STATUS_TABS: { value: ApprovalStatus | "all"; label: string }[] = [
  { value: "all", label: "All" },
  { value: "pending", label: "Pending" },
  { value: "approved", label: "Approved" },
  { value: "rejected", label: "Rejected" },
  { value: "expired", label: "Expired" },
]

const STATUS_BADGE_CLASSES: Record<ApprovalStatus, string> = {
  pending: "bg-blue-100 text-blue-800 dark:bg-blue-900/30 dark:text-blue-400",
  pending_approval: "bg-blue-100 text-blue-800 dark:bg-blue-900/30 dark:text-blue-400",
  approved: "bg-green-100 text-green-800 dark:bg-green-900/30 dark:text-green-400",
  rejected: "bg-red-100 text-red-800 dark:bg-red-900/30 dark:text-red-400",
  expired: "bg-gray-100 text-gray-600 dark:bg-gray-800 dark:text-gray-400",
}

function formatTimestamp(ts: string): string {
  try {
    const d = new Date(ts)
    return d.toLocaleString()
  } catch {
    return ts
  }
}

function formatTTL(expiresAt: string): { text: string; expired: boolean } {
  const expiry = new Date(expiresAt)
  const now = new Date()
  const diff = expiry.getTime() - now.getTime()

  if (diff <= 0) {
    return { text: "Expired", expired: true }
  }

  const totalSeconds = Math.floor(diff / 1000)
  const minutes = Math.floor(totalSeconds / 60)
  const seconds = totalSeconds % 60

  if (minutes > 0) {
    return { text: `${minutes}m ${seconds}s`, expired: false }
  }
  return { text: `${seconds}s`, expired: false }
}

function TTLCountdown({ expiresAt }: { expiresAt: string }) {
  const [ttl, setTTL] = useState(() => formatTTL(expiresAt))

  useEffect(() => {
    const interval = setInterval(() => {
      setTTL(formatTTL(expiresAt))
    }, 1000)
    return () => clearInterval(interval)
  }, [expiresAt])

  return (
    <span
      className={cn(
        "inline-flex items-center gap-1 font-mono text-sm font-medium",
        ttl.expired ? "text-red-600 dark:text-red-400" : "text-amber-600 dark:text-amber-400"
      )}
    >
      <Timer className="size-3.5" />
      {ttl.text}
    </span>
  )
}

function PendingApprovalCard({
  approval,
  onApprove,
  onReject,
  isApproving,
  isRejecting,
}: {
  approval: ApprovalEntry
  onApprove: (id: number) => void
  onReject: (id: number) => void
  isApproving: boolean
  isRejecting: boolean
}) {
  const [dialogOpen, setDialogOpen] = useState(false)
  const [dialogAction, setDialogAction] = useState<"approve" | "reject">("approve")
  const [reason, setReason] = useState("")

  const openDialog = (action: "approve" | "reject") => {
    setDialogAction(action)
    setReason("")
    setDialogOpen(true)
  }

  const handleConfirm = () => {
    if (!reason.trim()) return
    if (dialogAction === "approve") {
      onApprove(approval.id)
    } else {
      onReject(approval.id)
    }
    setDialogOpen(false)
  }

  return (
    <>
      <Card className="border-l-4 border-l-blue-500">
        <CardHeader className="pb-3">
          <div className="flex items-start justify-between gap-3">
            <div className="flex items-center gap-2">
              <Clock className="size-5 text-blue-600 dark:text-blue-400" />
              <CardTitle className="text-base font-semibold">{approval.tool_name}</CardTitle>
            </div>
            <div className="flex items-center gap-2">
              <Badge className={cn("capitalize", STATUS_BADGE_CLASSES[approval.status])}>
                {approval.status === "pending_approval" ? "Pending" : approval.status}
              </Badge>
              {approval.expires_at && <TTLCountdown expiresAt={approval.expires_at} />}
            </div>
          </div>
        </CardHeader>
        <CardContent className="space-y-4">
          <div>
            <p className="mb-1 text-xs font-medium text-muted-foreground">Command Preview</p>
            <div className="rounded-md bg-muted/50 p-3">
              <code className="font-mono text-sm break-all">{approval.redacted_payload}</code>
            </div>
          </div>

          <div>
            <p className="mb-1 text-xs font-medium text-muted-foreground">Policy Decision</p>
            <p className="text-sm">{approval.policy_decision}</p>
          </div>

          <div className="flex items-center gap-2 pt-2">
            <Button
              variant="default"
              size="sm"
              className="bg-green-600 hover:bg-green-700 text-white"
              onClick={() => openDialog("approve")}
              disabled={isApproving || isRejecting}
            >
              {isApproving ? <Loader2 className="size-4 animate-spin" /> : <CheckCircle2 className="size-4" />}
              Approve
            </Button>
            <Button
              variant="destructive"
              size="sm"
              onClick={() => openDialog("reject")}
              disabled={isApproving || isRejecting}
            >
              {isRejecting ? <Loader2 className="size-4 animate-spin" /> : <XCircle className="size-4" />}
              Reject
            </Button>
          </div>
        </CardContent>
      </Card>

      <Dialog open={dialogOpen} onOpenChange={setDialogOpen}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>
              {dialogAction === "approve" ? "Approve" : "Reject"} Command Approval
            </DialogTitle>
            <DialogDescription>
              {dialogAction === "approve"
                ? "You are about to approve this command. Please provide a reason for your decision."
                : "You are about to reject this command. Please provide a reason for your decision."}
            </DialogDescription>
          </DialogHeader>

          <div className="space-y-3">
            <div>
              <p className="mb-1 text-xs font-medium text-muted-foreground">Command</p>
              <div className="rounded-md bg-muted/50 p-2">
                <code className="font-mono text-xs break-all">{approval.redacted_payload}</code>
              </div>
            </div>

            <div className="space-y-2">
              <Label htmlFor="decision-reason">Reason (required)</Label>
              <Textarea
                id="decision-reason"
                placeholder="Enter your reason for this decision..."
                value={reason}
                onChange={(e) => setReason(e.target.value)}
                rows={3}
                required
              />
            </div>
          </div>

          <DialogFooter>
            <Button variant="outline" onClick={() => setDialogOpen(false)}>
              Cancel
            </Button>
            <Button
              variant={dialogAction === "approve" ? "default" : "destructive"}
              onClick={handleConfirm}
              disabled={!reason.trim()}
              className={dialogAction === "approve" ? "bg-green-600 hover:bg-green-700" : ""}
            >
              {dialogAction === "approve" ? "Confirm Approve" : "Confirm Reject"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </>
  )
}

function ResolvedApprovalItem({ approval }: { approval: ApprovalEntry }) {
  const isApproved = approval.status === "approved"
  const isRejected = approval.status === "rejected"
  const isExpired = approval.status === "expired"

  return (
    <div className="flex items-start gap-3 rounded-lg border p-3">
      <div className="mt-0.5">
        {isApproved && <CheckCircle2 className="size-5 text-green-600 dark:text-green-400" />}
        {isRejected && <XCircle className="size-5 text-red-600 dark:text-red-400" />}
        {isExpired && <Clock className="size-5 text-gray-500 dark:text-gray-400" />}
      </div>
      <div className="min-w-0 flex-1 space-y-1">
        <div className="flex items-center gap-2 flex-wrap">
          <span className="font-medium text-sm">{approval.tool_name}</span>
          <Badge className={cn("capitalize", STATUS_BADGE_CLASSES[approval.status])}>
            {approval.status === "pending_approval" ? "Pending" : approval.status}
          </Badge>
        </div>
        <div className="rounded bg-muted/30 p-2">
          <code className="font-mono text-xs break-all text-muted-foreground">{approval.redacted_payload}</code>
        </div>
        <div className="flex flex-wrap gap-x-4 gap-y-1 text-xs text-muted-foreground">
          {approval.approved_by && (
            <span>
              <span className="font-medium">By:</span> {approval.approved_by}
            </span>
          )}
          {approval.decision_reason && (
            <span>
              <span className="font-medium">Reason:</span> {approval.decision_reason}
            </span>
          )}
          {approval.resolved_at && (
            <span>
              <span className="font-medium">Resolved:</span> {formatTimestamp(approval.resolved_at)}
            </span>
          )}
        </div>
      </div>
    </div>
  )
}

export default function ApprovalsPage() {
  const queryClient = useQueryClient()
  const [statusFilter, setStatusFilter] = useState<ApprovalStatus | "all">("all")
  const [pendingAction, setPendingAction] = useState<{ id: number; action: "approve" | "reject" } | null>(null)

  const {
    data,
    isLoading,
    isError,
    error,
    isFetching,
  } = useQuery({
    queryKey: ["approvals", statusFilter],
    queryFn: async () => {
      const result = await listApprovals(statusFilter === "all" ? undefined : statusFilter)
      return { approvals: result.approvals ?? [], total: result.total ?? result.approvals?.length ?? 0 }
    },
    refetchInterval: 10_000,
  })

  const approveMutation = useMutation({
    mutationFn: async ({ id, reason }: { id: number; reason: string }) => {
      await approveApproval(id, reason)
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["approvals"] })
    },
  })

  const rejectMutation = useMutation({
    mutationFn: async ({ id, reason }: { id: number; reason: string }) => {
      await rejectApproval(id, reason)
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["approvals"] })
    },
  })

  const handleApprove = useCallback(
    async (id: number) => {
      setPendingAction({ id, action: "approve" })
      try {
        await approveMutation.mutateAsync({ id, reason: "Approved via admin UI" })
      } finally {
        setPendingAction(null)
      }
    },
    [approveMutation]
  )

  const handleReject = useCallback(
    async (id: number) => {
      setPendingAction({ id, action: "reject" })
      try {
        await rejectMutation.mutateAsync({ id, reason: "Rejected via admin UI" })
      } finally {
        setPendingAction(null)
      }
    },
    [rejectMutation]
  )

  const pendingApprovals = data?.approvals.filter(
    (a) => a.status === "pending" || a.status === "pending_approval"
  ) ?? []
  const resolvedApprovals = data?.approvals.filter(
    (a) => a.status !== "pending" && a.status !== "pending_approval"
  ) ?? []

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-1 rounded-lg border bg-card p-1">
          {STATUS_TABS.map((tab) => (
            <button
              key={tab.value}
              onClick={() => setStatusFilter(tab.value)}
              className={cn(
                "rounded-md px-3 py-1.5 text-sm font-medium transition-colors",
                statusFilter === tab.value
                  ? "bg-primary text-primary-foreground"
                  : "text-muted-foreground hover:bg-muted hover:text-foreground"
              )}
            >
              {tab.label}
            </button>
          ))}
        </div>

        <div className="flex items-center gap-3">
          {isFetching && !isLoading && (
            <div className="flex items-center gap-1.5">
              <Loader2 className="size-4 animate-spin text-muted-foreground" />
              <span className="text-xs text-muted-foreground">Refreshing…</span>
            </div>
          )}
          {data && (
            <p className="text-sm text-muted-foreground">
              {data.total} approval{data.total !== 1 ? "s" : ""}
            </p>
          )}
        </div>
      </div>

      {isLoading && (
        <div className="space-y-4">
          {[1, 2, 3].map((i) => (
            <Card key={i}>
              <CardHeader>
                <Skeleton className="h-6 w-48" />
              </CardHeader>
              <CardContent className="space-y-3">
                <Skeleton className="h-16 w-full" />
                <Skeleton className="h-8 w-32" />
              </CardContent>
            </Card>
          ))}
        </div>
      )}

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

      {!isLoading && !isError && data && data.approvals.length > 0 && (
        <div className="space-y-6">
          {pendingApprovals.length > 0 && (
            <div className="space-y-4">
              <h2 className="text-lg font-semibold">Pending Approvals ({pendingApprovals.length})</h2>
              <div className="grid gap-4 lg:grid-cols-2 xl:grid-cols-3">
                {pendingApprovals.map((approval) => (
                  <PendingApprovalCard
                    key={approval.id}
                    approval={approval}
                    onApprove={handleApprove}
                    onReject={handleReject}
                    isApproving={pendingAction?.id === approval.id && pendingAction?.action === "approve"}
                    isRejecting={pendingAction?.id === approval.id && pendingAction?.action === "reject"}
                  />
                ))}
              </div>
            </div>
          )}

          {resolvedApprovals.length > 0 && (
            <div className="space-y-4">
              <h2 className="text-lg font-semibold">
                {statusFilter === "all" ? "Resolved Approvals" : `${statusFilter.charAt(0).toUpperCase() + statusFilter.slice(1)} Approvals`} ({resolvedApprovals.length})
              </h2>
              <div className="space-y-2">
                {resolvedApprovals.map((approval) => (
                  <ResolvedApprovalItem key={approval.id} approval={approval} />
                ))}
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  )
}
