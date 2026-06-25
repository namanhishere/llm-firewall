import { useState, useEffect } from "react"
import { AlertTriangle, X } from "lucide-react"
import { Button } from "@/components/ui/button"

interface SessionExpiryBannerProps {
  expiresAt: string
  onDismiss?: () => void
  warningThresholdMinutes?: number
}

export function SessionExpiryBanner({
  expiresAt,
  onDismiss,
  warningThresholdMinutes = 5,
}: SessionExpiryBannerProps) {
  const [isVisible, setIsVisible] = useState(false)
  const [timeRemaining, setTimeRemaining] = useState<string>("")

  useEffect(() => {
    const updateTimeRemaining = () => {
      const expires = new Date(expiresAt)
      const now = new Date()
      const diff = expires.getTime() - now.getTime()

      if (diff <= 0) {
        setIsVisible(true)
        setTimeRemaining("Session expired")
        return
      }

      const minutes = Math.floor(diff / (1000 * 60))
      const seconds = Math.floor((diff % (1000 * 60)) / 1000)

      if (minutes < warningThresholdMinutes) {
        setIsVisible(true)
        if (minutes > 0) {
          setTimeRemaining(`${minutes}m ${seconds}s remaining`)
        } else {
          setTimeRemaining(`${seconds}s remaining`)
        }
      } else {
        setIsVisible(false)
      }
    }

    updateTimeRemaining()
    const interval = setInterval(updateTimeRemaining, 1000)

    return () => clearInterval(interval)
  }, [expiresAt, warningThresholdMinutes])

  if (!isVisible) return null

  const isExpired = timeRemaining === "Session expired"

  return (
    <div
      className={`flex items-center justify-between gap-4 px-4 py-3 ${
        isExpired
          ? "bg-destructive/10 text-destructive"
          : "bg-yellow-50 text-yellow-800 dark:bg-yellow-900/20 dark:text-yellow-200"
      }`}
      role="alert"
    >
      <div className="flex items-center gap-3">
        <AlertTriangle className="size-5 flex-shrink-0" />
        <div className="flex flex-col">
          <span className="text-sm font-medium">
            {isExpired ? "Session Expired" : "Session Expiring Soon"}
          </span>
          <span className="text-sm">{timeRemaining}</span>
        </div>
      </div>
      <div className="flex items-center gap-2">
        <Button
          variant="ghost"
          size="sm"
          className={`h-auto px-2 py-1 text-xs ${
            isExpired
              ? "hover:bg-destructive/20"
              : "hover:bg-yellow-100 dark:hover:bg-yellow-800/30"
          }`}
          onClick={() => {
            setIsVisible(false)
            onDismiss?.()
          }}
        >
          <X className="size-4" />
        </Button>
      </div>
    </div>
  )
}
