import { Navigate, Outlet, useLocation } from "react-router-dom";
import { useAuth } from "../auth/useAuth";
import PageLoading from "./PageLoading";

export default function ProtectedRoute() {
  const { initializing, user } = useAuth();
  const location = useLocation();

  if (initializing) {
    // On a reload the session lives only in the HttpOnly cookie, so this waits
    // for /api/me. Blank at first, a spinner only if that takes a while.
    return <PageLoading fullPage />;
  }

  if (!user) {
    return <Navigate to="/login" replace state={{ from: location.pathname }} />;
  }

  return <Outlet />;
}
