import { useState, type FormEvent } from "react"
import { useNavigate, useLocation, useSearchParams } from "react-router-dom"
import { Server, Loader2, AlertTriangle } from "lucide-react"
import { useAuth } from "@/contexts/AuthContext"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import {
  Card,
  CardContent,
  CardDescription,
  CardFooter,
  CardHeader,
  CardTitle,
} from "@/components/ui/card"

export default function LoginPage() {
  const { login, changePassword, mustChangePassword } = useAuth()
  const navigate = useNavigate()
  const location = useLocation()
  const [searchParams] = useSearchParams()

  const from = (location.state as { from?: Location })?.from?.pathname ?? "/"
  const sessionExpired = searchParams.get("expired") === "true"

  const [username, setUsername] = useState("")
  const [password, setPassword] = useState("")
  const [error, setError] = useState<string | null>(null)
  const [isSubmitting, setIsSubmitting] = useState(false)

  // Password change form state
  const [oldPassword, setOldPassword] = useState("")
  const [newPassword, setNewPassword] = useState("")
  const [confirmPassword, setConfirmPassword] = useState("")
  const [passwordChangeError, setPasswordChangeError] = useState<string | null>(null)
  const [passwordChangeSuccess, setPasswordChangeSuccess] = useState(false)

  async function handleLoginSubmit(e: FormEvent) {
    e.preventDefault()
    setError(null)
    setIsSubmitting(true)

    try {
      const result = await login(username, password)
      if (result.mustChangePassword) {
        // Stay on login page, show password change form
        setIsSubmitting(false)
        return
      }
      navigate(from, { replace: true })
    } catch (err: unknown) {
      const message =
        err instanceof Error ? err.message : "Invalid credentials"
      setError(message)
    } finally {
      setIsSubmitting(false)
    }
  }

  async function handlePasswordChangeSubmit(e: FormEvent) {
    e.preventDefault()
    setPasswordChangeError(null)

    if (newPassword.length < 8) {
      setPasswordChangeError("New password must be at least 8 characters")
      return
    }

    if (newPassword !== confirmPassword) {
      setPasswordChangeError("Passwords do not match")
      return
    }

    setIsSubmitting(true)

    try {
      await changePassword(oldPassword, newPassword)
      setPasswordChangeSuccess(true)
      // Redirect after short delay to show success message
      setTimeout(() => {
        navigate(from, { replace: true })
      }, 1500)
    } catch (err: unknown) {
      const message =
        err instanceof Error ? err.message : "Failed to change password"
      setPasswordChangeError(message)
    } finally {
      setIsSubmitting(false)
    }
  }

  // Show password change form when mustChangePassword is true
  if (passwordChangeSuccess) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-muted/40 p-4">
        <Card className="w-full max-w-sm">
          <CardHeader className="space-y-1 text-center">
            <div className="mx-auto flex size-12 items-center justify-center rounded-xl bg-green-500 text-white">
              <Server className="size-6" />
            </div>
            <CardTitle className="text-2xl">Password Changed</CardTitle>
            <CardDescription>
              Your password has been updated successfully.
            </CardDescription>
          </CardHeader>
          <CardContent className="text-center text-sm text-muted-foreground">
            Redirecting to dashboard...
          </CardContent>
        </Card>
      </div>
    )
  }

  return (
    <div className="flex min-h-screen items-center justify-center bg-muted/40 p-4">
      <Card className="w-full max-w-sm">
        <CardHeader className="space-y-1 text-center">
          <div className="mx-auto flex size-12 items-center justify-center rounded-xl bg-primary text-primary-foreground">
            <Server className="size-6" />
          </div>
          <CardTitle className="text-2xl">AI Gateway</CardTitle>
          <CardDescription>
            {passwordChangeSuccess ? "Password updated" : "Sign in to manage your gateway"}
          </CardDescription>
        </CardHeader>

        {sessionExpired && !mustChangePassword && (
          <CardContent>
            <div className="flex items-center gap-2 rounded-lg bg-yellow-50 p-3 text-sm text-yellow-800 dark:bg-yellow-900/20 dark:text-yellow-200">
              <AlertTriangle className="size-4 flex-shrink-0" />
              <span>Your session has expired. Please sign in again.</span>
            </div>
          </CardContent>
        )}

        {mustChangePassword ? (
          <form onSubmit={handlePasswordChangeSubmit}>
            <CardContent className="space-y-4">
              <div className="rounded-lg bg-yellow-50 p-3 text-sm text-yellow-800 dark:bg-yellow-900/20 dark:text-yellow-200">
                <p className="font-medium">Password Change Required</p>
                <p className="mt-1 text-yellow-700 dark:text-yellow-300">
                  You must change your password before continuing.
                </p>
              </div>

              <div className="space-y-2">
                <Label htmlFor="oldPassword">Current Password</Label>
                <Input
                  id="oldPassword"
                  type="password"
                  placeholder="••••••••"
                  value={oldPassword}
                  onChange={(e) => setOldPassword(e.target.value)}
                  required
                  autoComplete="current-password"
                />
              </div>

              <div className="space-y-2">
                <Label htmlFor="newPassword">New Password</Label>
                <Input
                  id="newPassword"
                  type="password"
                  placeholder="••••••••"
                  value={newPassword}
                  onChange={(e) => setNewPassword(e.target.value)}
                  required
                  autoComplete="new-password"
                />
              </div>

              <div className="space-y-2">
                <Label htmlFor="confirmPassword">Confirm New Password</Label>
                <Input
                  id="confirmPassword"
                  type="password"
                  placeholder="••••••••"
                  value={confirmPassword}
                  onChange={(e) => setConfirmPassword(e.target.value)}
                  required
                  autoComplete="new-password"
                />
              </div>

              {passwordChangeError && (
                <p className="text-sm font-medium text-destructive">
                  {passwordChangeError}
                </p>
              )}
            </CardContent>

            <CardFooter>
              <Button type="submit" className="w-full" disabled={isSubmitting}>
                {isSubmitting && (
                  <Loader2 className="mr-2 size-4 animate-spin" />
                )}
                Change Password
              </Button>
            </CardFooter>
          </form>
        ) : (
          <form onSubmit={handleLoginSubmit}>
            <CardContent className="space-y-4">
              <div className="space-y-2">
                <Label htmlFor="username">Username</Label>
                <Input
                  id="username"
                  type="text"
                  placeholder="admin"
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  required
                  autoComplete="username"
                />
              </div>

              <div className="space-y-2">
                <Label htmlFor="password">Password</Label>
                <Input
                  id="password"
                  type="password"
                  placeholder="••••••••"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  required
                  autoComplete="current-password"
                />
              </div>

              {error && (
                <p className="text-sm font-medium text-destructive">{error}</p>
              )}
            </CardContent>

            <CardFooter>
              <Button type="submit" className="w-full" disabled={isSubmitting}>
                {isSubmitting && (
                  <Loader2 className="mr-2 size-4 animate-spin" />
                )}
                Sign In
              </Button>
            </CardFooter>
          </form>
        )}
      </Card>
    </div>
  )
}
