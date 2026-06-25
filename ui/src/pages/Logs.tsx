import { useState } from "react"
import { useQuery } from "@tanstack/react-query"
import { ChevronDown, ChevronUp, ChevronLeft, ChevronRight, Loader2, SearchX, AlertCircle } from "lucide-react"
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
import { Input } from "@/components/ui/input"
import { Button } from "@/components/ui/button"
import { Skeleton } from "@/components/ui/skeleton"
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select"

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

interface LogEntry {
  id: string
  timestamp: string
  actor: string
  action: string
  target: string
  details: Record<string, unknown> | null
}

interface LogsResponse {
  data: LogEntry[]
  total: number
  limit: number
  offset: number
}

const ACTION_OPTIONS = [
  { value: "", label: "All Actions" },
  { value: "login", label: "Login" },
  { value: "logout", label: "Logout" },
  { value: "api_request", label: "API Request" },
  { value: "provider_call", label: "Provider Call" },
  { value: "command_check", label: "Command Check" },
  { value: "blocked_command", label: "Blocked Command" },
  { value: "user_created", label: "User Created" },
  { value: "user_deleted", label: "User Deleted" },
  { value: "secret_created", label: "Secret Created" },
  { value: "secret_deleted", label: "Secret Deleted" },
  { value: "provider_configured", label: "Provider Configured" },
  { value: "kill_switch", label: "Kill Switch" },
]

const PAGE_LIMIT = 50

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

export default function LogsPage() {
  const [action, setAction] = useState("")
  const [actor, setActor] = useState("")
  const [since, setSince] = useState("")
  const [until, setUntil] = useState("")
  const [offset, setOffset] = useState(0)
  const [expandedRows, setExpandedRows] = useState<Set<string>>(new Set())

  const {
    data,
    isLoading,
    isError,
    error,
    isFetching,
  } = useQuery<LogsResponse>({
    queryKey: ["logs", { action, actor, since, until, limit: PAGE_LIMIT, offset }],
    queryFn: async () => {
      const params: Record<string, string | number> = { limit: PAGE_LIMIT, offset }
      if (action) params.action = action
      if (actor) params.actor = actor
      if (since) params.since = since
      if (until) params.until = until
      const res = await api.get<LogsResponse>("/api/admin/logs", { params })
      return res.data
    },
  })

  function toggleRow(id: string) {
    setExpandedRows((prev) => {
      const next = new Set(prev)
      if (next.has(id)) {
        next.delete(id)
      } else {
        next.add(id)
      }
      return next
    })
  }

  const total = data?.total ?? 0
  const totalPages = Math.max(1, Math.ceil(total / PAGE_LIMIT))
  const currentPage = Math.floor(offset / PAGE_LIMIT) + 1
  const hasPrev = offset > 0
  const hasNext = offset + PAGE_LIMIT < total

  function handlePrevPage() {
    if (hasPrev) setOffset((o) => Math.max(0, o - PAGE_LIMIT))
  }

  function handleNextPage() {
    if (hasNext) setOffset((o) => o + PAGE_LIMIT)
  }

  // ------------------------------------------------------------------
  // Render
  // ------------------------------------------------------------------

  return (
    <div className="space-y-4">
      {/* Filters */}
      <div className="flex flex-wrap items-end gap-3 rounded-lg border bg-card p-4">
        {/* Action select */}
        <div className="flex flex-col gap-1.5">
          <label className="text-xs font-medium text-muted-foreground">Action</label>
          <Select value={action} onValueChange={(v) => { setAction(v); setOffset(0) }}>
            <SelectTrigger className="w-[180px]">
              <SelectValue placeholder="All Actions" />
            </SelectTrigger>
            <SelectContent>
              {ACTION_OPTIONS.map((opt) => (
                <SelectItem key={opt.value} value={opt.value}>
                  {opt.label}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>

        {/* Actor search */}
        <div className="flex flex-col gap-1.5">
          <label className="text-xs font-medium text-muted-foreground">Actor</label>
          <Input
            placeholder="Search actor..."
            value={actor}
            onChange={(e) => { setActor(e.target.value); setOffset(0) }}
            className="w-[200px]"
          />
        </div>

        {/* Since date */}
        <div className="flex flex-col gap-1.5">
          <label className="text-xs font-medium text-muted-foreground">Since</label>
          <Input
            type="date"
            value={since}
            onChange={(e) => { setSince(e.target.value); setOffset(0) }}
            className="w-[180px]"
          />
        </div>

        {/* Until date */}
        <div className="flex flex-col gap-1.5">
          <label className="text-xs font-medium text-muted-foreground">Until</label>
          <Input
            type="date"
            value={until}
            onChange={(e) => { setUntil(e.target.value); setOffset(0) }}
            className="w-[180px]"
          />
        </div>

        {/* Fetching indicator */}
        {isFetching && !isLoading && (
          <div className="flex items-center gap-1.5 self-end pb-0.5">
            <Loader2 className="size-4 animate-spin text-muted-foreground" />
            <span className="text-xs text-muted-foreground">Refreshing…</span>
          </div>
        )}
      </div>

      {/* Loading state */}
      {isLoading && (
        <div className="rounded-lg border">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Timestamp</TableHead>
                <TableHead>Actor</TableHead>
                <TableHead>Action</TableHead>
                <TableHead>Target</TableHead>
                <TableHead>Details</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {Array.from({ length: 8 }).map((_, i) => (
                <TableRow key={`skel-${i}`}>
                  <TableCell><Skeleton className="h-4 w-36" /></TableCell>
                  <TableCell><Skeleton className="h-4 w-24" /></TableCell>
                  <TableCell><Skeleton className="h-4 w-28" /></TableCell>
                  <TableCell><Skeleton className="h-4 w-32" /></TableCell>
                  <TableCell><Skeleton className="h-4 w-16" /></TableCell>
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
            <p className="text-sm font-medium text-destructive">Failed to load logs</p>
            <p className="mt-1 text-xs text-muted-foreground">
              {error instanceof Error ? error.message : "An unexpected error occurred"}
            </p>
          </div>
        </div>
      )}

      {/* Empty state */}
      {!isLoading && !isError && data && data.data.length === 0 && (
        <div className="flex flex-col items-center justify-center gap-3 rounded-lg border bg-card py-16 text-center">
          <SearchX className="size-8 text-muted-foreground" />
          <div>
            <p className="text-sm font-medium">No logs found</p>
            <p className="mt-1 text-xs text-muted-foreground">
              Try adjusting your filters or date range
            </p>
          </div>
        </div>
      )}

      {/* Data table */}
      {!isLoading && !isError && data && data.data.length > 0 && (
        <div className="rounded-lg border">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead className="w-[180px]">Timestamp</TableHead>
                <TableHead>Actor</TableHead>
                <TableHead>Action</TableHead>
                <TableHead>Target</TableHead>
                <TableHead className="w-[80px]">Details</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {data.data.map((log) => {
                const isExpanded = expandedRows.has(log.id)
                return (
                  <>
                    <TableRow
                      key={log.id}
                      className={isExpanded ? "!border-b-0 bg-muted/30" : undefined}
                      aria-expanded={isExpanded}
                    >
                      <TableCell className="text-xs text-muted-foreground whitespace-nowrap">
                        {formatTimestamp(log.timestamp)}
                      </TableCell>
                      <TableCell className="font-medium whitespace-nowrap">
                        {log.actor}
                      </TableCell>
                      <TableCell>
                        <span className="inline-flex items-center rounded-md bg-muted px-2 py-0.5 text-xs font-medium">
                          {log.action}
                        </span>
                      </TableCell>
                      <TableCell className="max-w-[200px] truncate">
                        {log.target || <span className="text-muted-foreground">—</span>}
                      </TableCell>
                      <TableCell>
                        <Button
                          variant="ghost"
                          size="xs"
                          onClick={() => toggleRow(log.id)}
                          aria-label={isExpanded ? "Collapse details" : "Expand details"}
                          className={cn(
                            "transition-transform duration-200",
                            isExpanded && "text-foreground",
                          )}
                        >
                          {isExpanded ? (
                            <ChevronUp className="size-3.5" />
                          ) : (
                            <ChevronDown className="size-3.5" />
                          )}
                        </Button>
                      </TableCell>
                    </TableRow>

                    {/* Expanded details row */}
                    {isExpanded && (
                      <TableRow key={`${log.id}-details`} className="bg-muted/30">
                        <TableCell colSpan={5}>
                          <pre className="max-h-64 overflow-auto rounded bg-muted/50 p-3 text-xs leading-relaxed font-mono whitespace-pre-wrap break-all">
                            {log.details
                              ? JSON.stringify(log.details, null, 2)
                              : "No details available"}
                          </pre>
                        </TableCell>
                      </TableRow>
                    )}
                  </>
                )
              })}
            </TableBody>
          </Table>
        </div>
      )}

      {/* Pagination */}
      {!isLoading && !isError && data && data.total > 0 && (
        <div className="flex items-center justify-between">
          <p className="text-xs text-muted-foreground">
            Showing {offset + 1}–{Math.min(offset + PAGE_LIMIT, total)} of {total} entries
          </p>
          <div className="flex items-center gap-2">
            <Button
              variant="outline"
              size="sm"
              onClick={handlePrevPage}
              disabled={!hasPrev}
            >
              <ChevronLeft className="size-4" />
              Previous
            </Button>
            <span className="text-xs text-muted-foreground tabular-nums">
              Page {currentPage} of {totalPages}
            </span>
            <Button
              variant="outline"
              size="sm"
              onClick={handleNextPage}
              disabled={!hasNext}
            >
              Next
              <ChevronRight className="size-4" />
            </Button>
          </div>
        </div>
      )}
    </div>
  )
}
