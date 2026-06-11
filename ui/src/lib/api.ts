import axios from "axios"

const AUTH_TOKEN_KEY = "auth_token"

const api = axios.create({
  baseURL: "/",
  headers: { "Content-Type": "application/json" },
})

/** Read token from localStorage and attach Authorization header */
api.interceptors.request.use((config) => {
  const token = localStorage.getItem(AUTH_TOKEN_KEY)
  if (token && config.headers) {
    config.headers.Authorization = `Bearer ${token}`
  }
  return config
})

/** On 401, clear token and redirect to login (unless already there) */
api.interceptors.response.use(
  (response) => response,
  (error) => {
    if (
      error.response?.status === 401 &&
      window.location.pathname !== "/login"
    ) {
      localStorage.removeItem(AUTH_TOKEN_KEY)
      window.location.href = "/login"
    }
    return Promise.reject(error)
  },
)

export { AUTH_TOKEN_KEY }
export default api
