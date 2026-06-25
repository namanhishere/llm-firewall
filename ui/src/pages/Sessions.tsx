import { useState } from "react"
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query"
import { Clock, Monitor, Globe, LogOut, RefreshCw, Loader2 } from "lucide-react"
import api from "@/lib/api"
import { useAuth } from "@/contexts/AuthContext"
import { Button } from "@/components/ui/button"
import { Badge } from "@/components/ui/badge"
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card"
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table"

interface SessionInfo {
  session_id: string
  expires_at: string
  client_ip: string
  user_agent: string
  created_at: string
}

interface SessionListResponse {
  sessions: SessionInfo[]
  total: number
}

export default function SessionsPage() {
  const { logout } = useAuth()
  const queryClient = useQueryClient()
  const [isLoggingOut, setIsLoggingOut] = useState(false)

  // Fetch current session info
  const { data: currentSession, isLoading: isLoadingCurrent } = useQuery({
    queryKey: ["currentSession"],
    queryFn: async () => {
      const response = await api.get<SessionInfo>("/api/auth/session")
      return response.data
    },
  })

  // Fetch all sessions
  const { data: sessionsData, isLoading: isLoadingSessions } = useQuery({
    queryKey: ["sessions"],
    queryFn: async () => {
      const response = await api.get<SessionListResponse>("/api/admin/sessions")
      return response.data
    },
    retry: false,
  })

  // Refresh session mutation
  const refreshMutation = useMutation({
    mutationFn: async () => {
      await api.post("/api/auth/refresh")
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["currentSession"] })
    },
  })

  // Logout all sessions mutation
  const logoutAllMutation = useMutation({
    mutationFn: async () => {
      await api.post("/api/auth/logout")
    },
    onSuccess: () => {
      logout()
    },
  })

  const handleLogoutAll = async () => {
    setIsLoggingOut(true)
    try {
      await logoutAllMutation.mutateAsync()
    } finally {
      setIsLoggingOut(false)
    }
  }

  const formatDate = (dateString: string) => {
    return new Date(dateString).toLocaleString()
  }

  const formatTimeRemaining = (expiresAt: string) => {
    const expires = new Date(expiresAt)
    const now = new Date()
    const diff = expires.getTime() - now.getTime()

    if (diff <= 0) return "Expired"

    const hours = Math.floor(diff / (1000 * 60 * 60))
    const minutes = Math.floor((diff % (1000 * 60 * 60)) / (1000 * 60))

    if (hours > 0) return `${hours}h ${minutes}m`
    return `${minutes}m`
  }

  const isSessionExpired = (expiresAt: string) => {
    return new Date(expiresAt) < new Date()
  }

  const isCurrentSession = (sessionId: string) => {
    return currentSession?.session_id === sessionId
  }

  return (
    <div className="container mx-auto max-w-4xl space-y-6 p-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-3xl font-bold">Sessions</h1>
          <p className="text-muted-foreground">
            Manage your active sessions
          </p>
        </div>
        <div className="flex gap-2">
          <Button
            variant="outline"
            size="sm"
            onClick={() => refreshMutation.mutate()}
            disabled={refreshMutation.isPending}
          >
            {refreshMutation.isPending ? (
              <Loader2 className="mr-2 size-4 animate-spin" />
            ) : (
              <RefreshCw className="mr-2 size-4" />
            )}
            Refresh Session
          </Button>
          <Button
            variant="destructive"
            size="sm"
            onClick={handleLogoutAll}
            disabled={isLoggingOut}
          >
            {isLoggingOut ? (
              <Loader2 className="mr-2 size-4 animate-spin" />
            ) : (
              <LogOut className="mr-2 size-4" />
            )}
            Sign Out All
          </Button>
        </div>
      </div>

      {/* Current Session Card */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Clock className="size-5" />
            Current Session
          </CardTitle>
          <CardDescription>
            Your currently active session information
          </CardDescription>
        </CardHeader>
        <CardContent>
          {isLoadingCurrent ? (
            <div className="flex items-center justify-center py-8">
              <Loader2 className="size-6 animate-spin text-muted-foreground" />
            </div>
          ) : currentSession ? (
            <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-4">
              <div className="space-y-1">
                <p className="text-sm text-muted-foreground">Session ID</p>
                <p className="font-mono text-sm">
                  {currentSession.session_id.slice(0, 12)}...
                </p>
              </div>
              <div className="space-y-1">
                <p className="text-sm text-muted-foreground">Created</p>
                <p className="text-sm">
                  {formatDate(currentSession.created_at)}
                </p>
              </div>
              <div className="space-y-1">
                <p className="text-sm text-muted-foreground">Expires</p>
                <div className="flex items-center gap-2">
                  <p className="text-sm">
                    {formatDate(currentSession.expires_at)}
                  </p>
                  <Badge
                    variant={
                      isSessionExpired(currentSession.expires_at)
                        ? "destructive"
                        : "secondary"
                    }
                  >
                    {formatTimeRemaining(currentSession.expires_at)}
                  </Badge>
                </div>
              </div>
              <div className="space-y-1">
                <p className="text-sm text-muted-foreground">IP Address</p>
                <div className="flex items-center gap-2">
                  <Globe className="size-4 text-muted-foreground" />
                  <p className="text-sm">{currentSession.client_ip}</p>
                </div>
              </div>
            </div>
          ) : (
            <p className="text-sm text-muted-foreground">
              No active session found.
            </p>
          )}
        </CardContent>
      </Card>

      {/* All Sessions Table */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Monitor className="size-5" />
            All Sessions
          </CardTitle>
          <CardDescription>
            View and manage all active sessions for your account
          </CardDescription>
        </CardHeader>
        <CardContent>
          {isLoadingSessions ? (
            <div className="flex items-center justify-center py-8">
              <Loader2 className="size-6 animate-spin text-muted-foreground" />
            </div>
          ) : sessionsData?.sessions && sessionsData.sessions.length > 0 ? (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Session</TableHead>
                  <TableHead>Created</TableHead>
                  <TableHead>Expires</TableHead>
                  <TableHead>IP Address</TableHead>
                  <TableHead>Status</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {sessionsData.sessions.map((session) => (
                  <TableRow key={session.session_id}>
                    <TableCell>
                      <div className="flex items-center gap-2">
                        <span className="font-mono text-sm">
                          {session.session_id.slice(0, 12)}...
                        </span>
                        {isCurrentSession(session.session_id) && (
                          <Badge variant="default">Current</Badge>
                        )}
                      </div>
                    </TableCell>
                    <TableCell className="text-sm">
                      {formatDate(session.created_at)}
                    </TableCell>
                    <TableCell className="text-sm">
                      {formatDate(session.expires_at)}
                    </TableCell>
                    <TableCell>
                      <div className="flex items-center gap-2">
                        <Globe className="size-4 text-muted-foreground" />
                        <span className="text-sm">{session.client_ip}</span>
                      </div>
                    </TableCell>
                    <TableCell>
                      <Badge
                        variant={
                          isSessionExpired(session.expires_at)
                            ? "destructive"
                            : "secondary"
                        }
                      >
                        {isSessionExpired(session.expires_at)
                          ? "Expired"
                          : "Active"}
                      </Badge>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          ) : (
            <p className="py-8 text-center text-sm text-muted-foreground">
              No sessions found.
            </p>
          )}
        </CardContent>
      </Card>
    </div>
  )
}
