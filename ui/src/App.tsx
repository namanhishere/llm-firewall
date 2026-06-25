import { BrowserRouter, Routes, Route } from "react-router-dom"
import { AuthProvider } from "@/contexts/AuthContext"
import Layout from "@/components/Layout"
import ProtectedRoute from "@/components/ProtectedRoute"
import LoginPage from "@/pages/Login"

// Lazy page imports (placeholder pages; content built in T38-T43)
import DashboardPage from "@/pages/Dashboard"
import UsersPage from "@/pages/Users"
import ProvidersPage from "@/pages/Providers"
import SecretsPage from "@/pages/Secrets"
import LogsPage from "@/pages/Logs"
import ApprovalsPage from "@/pages/Approvals"
import KillSwitchPage from "@/pages/KillSwitch"
import SessionsPage from "@/pages/Sessions"
import SettingsPage from "@/pages/Settings"

export default function App() {
  return (
    <BrowserRouter>
      <AuthProvider>
        <Routes>
          {/* Public route — no layout, no auth */}
          <Route path="/login" element={<LoginPage />} />

          {/* Protected routes — wrapped in Layout + auth guard */}
          <Route
            element={
              <ProtectedRoute>
                <Layout />
              </ProtectedRoute>
            }
          >
            <Route index element={<DashboardPage />} />
            <Route path="/users" element={<UsersPage />} />
            <Route path="/providers" element={<ProvidersPage />} />
            <Route path="/secrets" element={<SecretsPage />} />
            <Route path="/logs" element={<LogsPage />} />
            <Route path="/approvals" element={<ApprovalsPage />} />
            <Route path="/kill-switch" element={<KillSwitchPage />} />
            <Route path="/sessions" element={<SessionsPage />} />
            <Route path="/settings" element={<SettingsPage />} />
          </Route>
        </Routes>
      </AuthProvider>
    </BrowserRouter>
  )
}
