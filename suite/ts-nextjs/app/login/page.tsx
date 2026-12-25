"use client";

import React, { useState } from "react";
import { useSearchParams } from "next/navigation";
import { signInWithProvider } from "@/lib/auth-client";

export default function LoginPage() {
  const searchParams = useSearchParams();
  const nextUrl = searchParams.get("next");
  const [error, setError] = useState<string | null>(null);

  // Redirect back to the requested page after sign-in, defaulting to /dashboard.
  const destination = nextUrl && nextUrl !== "/login" ? nextUrl : "/dashboard";

  const handleLogin = async () => {
    setError(null);
    const ok = await signInWithProvider();
    if (ok) {
      window.location.href = destination;
    } else {
      setError("Authentication failed");
    }
  };

  return (
    <main>
      <h1>Sign in</h1>
      {error && <p role="alert">{error}</p>}
      <button type="button" onClick={handleLogin}>
        Continue
      </button>
    </main>
  );
}
