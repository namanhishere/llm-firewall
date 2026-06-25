import { useState } from "react"
import { NavLink, useLocation, Outlet } from "react-router-dom"
import {
  LayoutDashboard,
  Users,
  Server,
  Key,
  ScrollText,
  CheckCircle,
  AlertTriangle,
  Menu,
  LogOut,
  Clock,
  Settings,
} from "lucide-react"
import { cn } from "@/lib/utils"
import { useAuth } from "@/contexts/AuthContext"
import { Button } from "@/components/ui/button"
import { Separator } from "@/components/ui/separator"
import {
  Sheet,
  SheetContent,
  SheetTrigger,
} from "@/components/ui/sheet"
import { Avatar, AvatarFallback } from "@/components/ui/avatar"

interface NavItem {
  to: string
  label: string
  icon: React.ComponentType<{ className?: string }>
}

const navItems: NavItem[] = [
  { to: "/", label: "Dashboard", icon: LayoutDashboard },
  { to: "/users", label: "Users", icon: Users },
  { to: "/providers", label: "Providers", icon: Server },
  { to: "/secrets", label: "Secrets", icon: Key },
  { to: "/logs", label: "Logs", icon: ScrollText },
  { to: "/approvals", label: "Approvals", icon: CheckCircle },
  { to: "/kill-switch", label: "Kill Switch", icon: AlertTriangle },
  { to: "/sessions", label: "Sessions", icon: Clock },
  { to: "/settings", label: "Settings", icon: Settings },
]

const routeTitles: Record<string, string> = {
  "/": "Dashboard",
  "/users": "Users",
  "/providers": "Providers",
  "/secrets": "Secrets",
  "/logs": "Logs",
  "/approvals": "Approvals",
  "/kill-switch": "Kill Switch",
  "/sessions": "Sessions",
  "/settings": "Settings",
}

function SidebarContent({ onNavClick }: { onNavClick?: () => void }) {
  return (
    <div className="flex h-full flex-col px-3 py-4">
      {/* Logo */}
      <div className="mb-6 flex items-center gap-2 px-2">
        <div className="flex size-8 items-center justify-center rounded-lg bg-sidebar-primary text-sidebar-primary-foreground">
          <Server className="size-4" />
        </div>
        <span className="text-lg font-semibold text-sidebar-foreground">
          AI Gateway
        </span>
      </div>

      <Separator className="bg-sidebar-border" />

      {/* Navigation */}
      <nav className="mt-6 flex flex-col gap-1">
        {navItems.map((item) => (
          <NavLink
            key={item.to}
            to={item.to}
            end={item.to === "/"}
            onClick={onNavClick}
            className={({ isActive }) =>
              cn(
                "flex items-center gap-3 rounded-lg px-3 py-2 text-sm font-medium transition-colors",
                isActive
                  ? "bg-sidebar-accent text-sidebar-accent-foreground"
                  : "text-sidebar-foreground hover:bg-sidebar-accent/50 hover:text-sidebar-accent-foreground",
              )
            }
          >
            <item.icon className="size-4" />
            {item.label}
          </NavLink>
        ))}
      </nav>
    </div>
  )
}

export default function Layout() {
  const { user, logout } = useAuth()
  const location = useLocation()
  const [sheetOpen, setSheetOpen] = useState(false)

  const pageTitle = routeTitles[location.pathname] ?? "AI Gateway"

  return (
    <div className="flex h-screen overflow-hidden">
      {/* Desktop Sidebar */}
      <aside className="hidden w-64 shrink-0 border-r border-sidebar-border bg-sidebar md:flex md:flex-col">
        <SidebarContent />
      </aside>

      {/* Main content area */}
      <div className="flex flex-1 flex-col overflow-hidden">
        {/* Top header bar */}
        <header className="flex h-14 shrink-0 items-center gap-4 border-b bg-card px-4">
          {/* Mobile hamburger */}
          <Sheet open={sheetOpen} onOpenChange={setSheetOpen}>
            <SheetTrigger asChild>
              <Button variant="ghost" size="icon" className="md:hidden">
                <Menu className="size-5" />
                <span className="sr-only">Open sidebar</span>
              </Button>
            </SheetTrigger>
            <SheetContent side="left" className="w-64 p-0">
              <SidebarContent onNavClick={() => setSheetOpen(false)} />
            </SheetContent>
          </Sheet>

          {/* Page title */}
          <h1 className="text-base font-semibold truncate">{pageTitle}</h1>

          {/* Spacer */}
          <div className="flex-1" />

          {/* User info */}
          {user && (
            <div className="flex items-center gap-3">
              <div className="hidden flex-col items-end sm:flex">
                <span className="text-sm font-medium leading-none">
                  {user.username}
                </span>
                <span className="text-xs text-muted-foreground">
                  {user.isAdmin ? "Admin" : "User"}
                </span>
              </div>
              <Avatar className="size-8">
                <AvatarFallback className="text-xs">
                  {user.username.slice(0, 2).toUpperCase()}
                </AvatarFallback>
              </Avatar>

              <Separator orientation="vertical" className="h-6" />

              <Button
                variant="ghost"
                size="icon"
                onClick={logout}
                aria-label="Log out"
              >
                <LogOut className="size-4" />
              </Button>
            </div>
          )}
        </header>

        {/* Page content */}
        <main className="flex-1 overflow-y-auto p-6">
          <Outlet />
        </main>
      </div>
    </div>
  )
}
