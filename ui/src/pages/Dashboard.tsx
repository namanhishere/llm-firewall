import { useQuery } from "@tanstack/react-query"
import type { ComponentType, ReactNode } from "react"
import {
  Activity,
  BarChart3,
  Gauge,
  Hash,
  ShieldBan,
  Timer,
  Users,
  XCircle,
  type LucideIcon,
} from "lucide-react"
import { Bar, BarChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts"

import api from "@/lib/api"
import { cn } from "@/lib/utils"
import { Skeleton } from "@/components/ui/skeleton"
import {
  Card,
  CardContent,
  CardHeader,
  CardTitle,
  CardDescription,
} from "@/components/ui/card"

// ── API response types ──────────────────────────────────────────────────────

interface StatsResponse {
  total_requests: number
  total_tokens: number
  active_users: number
  blocked_commands: number
  error_rate: number
  avg_latency_ms: number
}

interface RequestCount {
  hour: string
  count: number
}

interface ProviderHealthItem {
  name: string
  status: "ok" | "degraded" | "down"
  latency_ms: number
}

interface ProvidersResponse {
  provider_health: ProviderHealthItem[]
}

// ── Query hooks ─────────────────────────────────────────────────────────────

function useStats() {
  return useQuery<StatsResponse>({
    queryKey: ["admin", "stats"],
    queryFn: async () => {
      const { data } = await api.get<StatsResponse>("/api/admin/stats")
      return data
    },
    refetchInterval: 30_000,
  })
}

function useRequests() {
  return useQuery<RequestCount[]>({
    queryKey: ["admin", "stats", "requests", "day"],
    queryFn: async () => {
      const { data } = await api.get<RequestCount[]>(
        "/api/admin/stats/requests?period=day",
      )
      return data
    },
    refetchInterval: 30_000,
  })
}

function useProviders() {
  return useQuery<ProvidersResponse>({
    queryKey: ["admin", "stats", "providers"],
    queryFn: async () => {
      const { data } = await api.get<ProvidersResponse>(
        "/api/admin/stats/providers",
      )
      return data
    },
    refetchInterval: 30_000,
  })
}

// ── Helpers ─────────────────────────────────────────────────────────────────

const STATUS_COLORS: Record<ProviderHealthItem["status"], string> = {
  ok: "bg-green-500",
  degraded: "bg-orange-500",
  down: "bg-red-500",
}

const STATUS_LABELS: Record<ProviderHealthItem["status"], string> = {
  ok: "Healthy",
  degraded: "Degraded",
  down: "Down",
}

function formatNumber(n: number): string {
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(1)}M`
  if (n >= 1_000) return `${(n / 1_000).toFixed(1)}K`
  return String(n)
}

function formatPercent(n: number): string {
  return `${Math.round(n * 100) / 100}%`
}

function formatLatency(ms: number): string {
  if (ms >= 1000) return `${(ms / 1000).toFixed(1)}s`
  return `${Math.round(ms)}ms`
}

// ── Stat card primitives ────────────────────────────────────────────────────

interface PrimaryStatCardProps {
  icon: LucideIcon | ComponentType<{ className?: string }>
  label: string
  value: ReactNode
  subtitle?: ReactNode
}

function PrimaryStatCard({ icon: Icon, label, value, subtitle }: PrimaryStatCardProps) {
  return (
    <Card>
      <CardHeader className="flex flex-row items-center gap-3 pb-3">
        <div className="flex size-9 shrink-0 items-center justify-center rounded-lg bg-muted text-muted-foreground">
          <Icon className="size-4" />
        </div>
        <CardTitle className="text-sm font-medium text-muted-foreground">
          {label}
        </CardTitle>
      </CardHeader>
      <CardContent className="space-y-1">
        <p className="text-2xl font-bold tabular-nums tracking-tight">
          {value}
        </p>
        {subtitle && (
          <p className="text-xs text-muted-foreground">{subtitle}</p>
        )}
      </CardContent>
    </Card>
  )
}

interface SecondaryStatCardProps {
  icon: LucideIcon | ComponentType<{ className?: string }>
  label: string
  value: ReactNode
  subtitle?: ReactNode
}

function SecondaryStatCard({ icon: Icon, label, value, subtitle }: SecondaryStatCardProps) {
  return (
    <Card>
      <CardHeader className="flex flex-row items-center gap-3 pb-3">
        <div className="flex size-8 shrink-0 items-center justify-center rounded-md bg-muted/70 text-muted-foreground">
          <Icon className="size-3.5" />
        </div>
        <CardTitle className="text-sm font-medium text-muted-foreground">
          {label}
        </CardTitle>
      </CardHeader>
      <CardContent className="space-y-1">
        <p className="text-xl font-bold tabular-nums tracking-tight">
          {value}
        </p>
        {subtitle && (
          <p className="text-xs text-muted-foreground">{subtitle}</p>
        )}
      </CardContent>
    </Card>
  )
}

// ── Loading skeletons ───────────────────────────────────────────────────────

function PrimaryStatCardSkeleton() {
  return (
    <Card>
      <CardHeader className="flex flex-row items-center gap-3 pb-4">
        <Skeleton className="size-9 rounded-lg" />
        <Skeleton className="h-4 w-20" />
      </CardHeader>
      <CardContent className="space-y-2">
        <Skeleton className="h-8 w-24" />
        <Skeleton className="h-3 w-16" />
      </CardContent>
    </Card>
  )
}

function SecondaryStatCardSkeleton() {
  return (
    <Card>
      <CardHeader className="flex flex-row items-center gap-3 pb-4">
        <Skeleton className="size-8 rounded-md" />
        <Skeleton className="h-4 w-18" />
      </CardHeader>
      <CardContent className="space-y-2">
        <Skeleton className="h-7 w-20" />
        <Skeleton className="h-3 w-14" />
      </CardContent>
    </Card>
  )
}

function ChartSkeleton() {
  return (
    <Card>
      <CardHeader>
        <Skeleton className="h-5 w-44" />
        <Skeleton className="h-4 w-64" />
      </CardHeader>
      <CardContent>
        <Skeleton className="h-[200px] w-full rounded-lg" />
      </CardContent>
    </Card>
  )
}

function ProviderHealthSkeleton() {
  return (
    <Card>
      <CardHeader>
        <Skeleton className="h-5 w-36" />
        <Skeleton className="h-4 w-56" />
      </CardHeader>
      <CardContent className="space-y-3">
        {Array.from({ length: 3 }).map((_, i) => (
          <div key={i} className="flex items-center gap-3">
            <Skeleton className="size-3 rounded-full" />
            <Skeleton className="h-4 flex-1" />
            <Skeleton className="h-3 w-16" />
          </div>
        ))}
      </CardContent>
    </Card>
  )
}

// ── Provider health card (data state) ───────────────────────────────────────

interface ProviderHealthCardProps {
  providers: ProviderHealthItem[]
}

function ProviderHealthCard({ providers }: ProviderHealthCardProps) {
  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-base font-semibold">
          Provider Health
        </CardTitle>
        <CardDescription>
          Real-time status of configured AI providers
        </CardDescription>
      </CardHeader>
      <CardContent>
        {providers.length === 0 ? (
          <p className="py-6 text-center text-sm text-muted-foreground">
            No providers configured yet.
          </p>
        ) : (
          <ul className="divide-y divide-border">
            {providers.map((p) => (
              <li
                key={p.name}
                className="flex items-center gap-3 py-2.5 first:pt-0 last:pb-0"
              >
                <div
                  className={cn(
                    "size-2.5 shrink-0 rounded-full",
                    STATUS_COLORS[p.status],
                  )}
                />
                <span className="flex-1 text-sm font-medium">{p.name}</span>
                <span className="text-xs text-muted-foreground">
                  {STATUS_LABELS[p.status]}
                </span>
                <span className="w-14 text-right text-xs tabular-nums text-muted-foreground">
                  {formatLatency(p.latency_ms)}
                </span>
              </li>
            ))}
          </ul>
        )}
      </CardContent>
    </Card>
  )
}

// ── Request volume chart ────────────────────────────────────────────────────

interface RequestVolumeChartProps {
  data: RequestCount[]
}

function RequestVolumeChart({ data }: RequestVolumeChartProps) {
  const hasData = data.length > 0 && data.some((d) => d.count > 0)

  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-base font-semibold">
          Request Volume (24h)
        </CardTitle>
        <CardDescription>Requests grouped by hour (UTC)</CardDescription>
      </CardHeader>
      <CardContent>
        {!hasData ? (
          <div className="flex items-center justify-center h-[200px]">
            <p className="text-sm text-muted-foreground">
              No request data for the past 24 hours.
            </p>
          </div>
        ) : (
          <ResponsiveContainer width="100%" height={240}>
            <BarChart
              data={data}
              margin={{ top: 4, right: 4, left: -16, bottom: 0 }}
            >
              <XAxis
                dataKey="hour"
                tickLine={false}
                axisLine={false}
                tick={{ fontSize: 11, fill: "hsl(0 0% 45.1%)" }}
                interval="preserveStartEnd"
              />
              <YAxis
                allowDecimals={false}
                tickLine={false}
                axisLine={false}
                tick={{ fontSize: 11, fill: "hsl(0 0% 45.1%)" }}
                width={36}
              />
              <Tooltip
                contentStyle={{
                  fontSize: 12,
                  borderRadius: "var(--radius)",
                  border: "1px solid hsl(0 0% 89.8%)",
                  backgroundColor: "hsl(0 0% 100%)",
                }}
                labelStyle={{ fontWeight: 600, marginBottom: 2 }}
              />
              <Bar
                dataKey="count"
                fill="hsl(0 0% 9%)"
                radius={[3, 3, 0, 0]}
                maxBarSize={20}
              />
            </BarChart>
          </ResponsiveContainer>
        )}
      </CardContent>
    </Card>
  )
}

// ── Error card ──────────────────────────────────────────────────────────────

function ErrorCard({ title, message }: { title: string; message?: string }) {
  return (
    <Card className="border-destructive/30 bg-destructive/5">
      <CardHeader className="flex flex-row items-start gap-3">
        <XCircle className="size-5 shrink-0 text-destructive" />
        <div className="space-y-1">
          <CardTitle className="text-sm font-semibold text-destructive">
            {title}
          </CardTitle>
          {message && (
            <CardDescription className="text-destructive/80">
              {message}
            </CardDescription>
          )}
        </div>
      </CardHeader>
      <CardContent>
        <p className="text-xs text-muted-foreground">
          The data will automatically refresh. If this persists, check that the
          gateway backend is running.
        </p>
      </CardContent>
    </Card>
  )
}

// ── Empty state ─────────────────────────────────────────────────────────────

function EmptyState() {
  return (
    <Card className="border-dashed">
      <CardContent className="flex flex-col items-center justify-center py-12 gap-4">
        <div className="flex size-12 items-center justify-center rounded-full bg-muted">
          <BarChart3 className="size-6 text-muted-foreground" />
        </div>
        <div className="text-center space-y-1">
          <p className="text-sm font-medium">No requests yet</p>
          <p className="text-xs text-muted-foreground max-w-xs">
            Start using the gateway to see metrics and activity data appear here.
          </p>
        </div>
      </CardContent>
    </Card>
  )
}

// ── Main dashboard page ─────────────────────────────────────────────────────

export default function DashboardPage() {
  const stats = useStats()
  const requests = useRequests()
  const providers = useProviders()

  // All three still loading → full skeleton view
  const allLoading = stats.isLoading && requests.isLoading && providers.isLoading

  if (allLoading) {
    return (
      <div className="space-y-6">
        {/* Primary stats row */}
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
          <PrimaryStatCardSkeleton />
          <PrimaryStatCardSkeleton />
          <PrimaryStatCardSkeleton />
          <PrimaryStatCardSkeleton />
        </div>
        {/* Secondary stats + chart + providers */}
        <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
          <SecondaryStatCardSkeleton />
          <SecondaryStatCardSkeleton />
        </div>
        <ChartSkeleton />
        <ProviderHealthSkeleton />
      </div>
    )
  }

  // Global API error (stats query failed completely)
  if (stats.isError) {
    return (
      <div className="space-y-4">
        <ErrorCard
          title="Failed to load dashboard data"
          message={
            stats.error instanceof Error
              ? stats.error.message
              : "Unknown error"
          }
        />
      </div>
    )
  }

  const s = stats.data

  // All metrics are zero → empty state
  const isEmpty =
    s &&
    s.total_requests === 0 &&
    s.total_tokens === 0 &&
    s.active_users === 0 &&
    s.blocked_commands === 0

  if (isEmpty) {
    return <EmptyState />
  }

  return (
    <div className="space-y-6">
      {/* Primary stats — 4 across */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <PrimaryStatCard
          icon={Activity}
          label="Total Requests"
          value={s ? formatNumber(s.total_requests) : "—"}
          subtitle="All time"
        />
        <PrimaryStatCard
          icon={Hash}
          label="Total Tokens"
          value={s ? formatNumber(s.total_tokens) : "—"}
          subtitle="All time"
        />
        <PrimaryStatCard
          icon={Users}
          label="Active Users"
          value={s ? String(s.active_users) : "—"}
          subtitle="Last 24 hours"
        />
        <PrimaryStatCard
          icon={ShieldBan}
          label="Blocked Commands"
          value={s ? String(s.blocked_commands) : "—"}
          subtitle="Last 24 hours"
        />
      </div>

      {/* Secondary stats — 2 across */}
      <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
        <SecondaryStatCard
          icon={Gauge}
          label="Error Rate"
          value={s ? formatPercent(s.error_rate) : "—"}
          subtitle="Last 1 hour"
        />
        <SecondaryStatCard
          icon={Timer}
          label="Avg Latency"
          value={s ? formatLatency(s.avg_latency_ms) : "—"}
          subtitle="Last 1 hour"
        />
      </div>

      {/* Chart */}
      <RequestVolumeChart data={requests.data ?? []} />

      {/* Provider health */}
      {providers.isLoading ? (
        <ProviderHealthSkeleton />
      ) : providers.isError ? (
        <ErrorCard
          title="Failed to load provider health"
          message={
            providers.error instanceof Error
              ? providers.error.message
              : undefined
          }
        />
      ) : (
        <ProviderHealthCard
          providers={providers.data?.provider_health ?? []}
        />
      )}
    </div>
  )
}
