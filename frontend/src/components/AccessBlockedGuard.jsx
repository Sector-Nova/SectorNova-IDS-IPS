import { useCallback, useEffect, useRef, useState } from "react";

const BLOCKED_MESSAGE = "Access blocked by SectorNova Security System";
const STATUS_CHECK_INTERVAL_MS = 4000;

export default function AccessBlockedGuard({ children }) {
  const [blocked, setBlocked] = useState(false);
  const [reason, setReason] = useState(BLOCKED_MESSAGE);
  const blockedRef = useRef(false);

  useEffect(() => {
    blockedRef.current = blocked;
  }, [blocked]);

  const markBlocked = useCallback((message) => {
    if (typeof message === "string" && message.trim()) setReason(message.trim());
    else setReason(BLOCKED_MESSAGE);
    setBlocked(true);
  }, []);

  const checkStatus = useCallback(async () => {
    try {
      const response = await fetch("/api/access-status", {
        method: "GET",
        cache: "no-store",
        credentials: "same-origin",
        headers: { Accept: "application/json" },
      });
      if (response.status === 403) {
        let message = BLOCKED_MESSAGE;
        try {
          const text = await response.text();
          if (text.trim()) message = text.trim();
        } catch {
          // Keep the default message when the body cannot be read.
        }
        markBlocked(message);
      } else if (response.ok && blockedRef.current) {
        window.location.reload();
      }
    } catch {
      // A temporary network failure should not replace the current page.
    }
  }, [markBlocked]);

  useEffect(() => {
    const onBlocked = (event) => {
      const detail = event?.detail;
      if (typeof detail === "string") markBlocked(detail);
      else markBlocked(detail?.message || detail?.reason);
    };
    window.addEventListener("sectornova:access-blocked", onBlocked);
    return () => window.removeEventListener("sectornova:access-blocked", onBlocked);
  }, [markBlocked]);

  useEffect(() => {
    checkStatus();
    const timer = window.setInterval(checkStatus, STATUS_CHECK_INTERVAL_MS);
    return () => window.clearInterval(timer);
  }, [checkStatus]);

  useEffect(() => {
    if (blocked) return undefined;
    let active = true;
    let socket;
    let retry;

    const connect = () => {
      if (!active) return;
      const url = new URL("/api/ws/status", window.location.href);
      url.protocol = window.location.protocol === "https:" ? "wss:" : "ws:";
      socket = new WebSocket(url.toString());
      socket.onmessage = (event) => {
        let payload;
        try {
          payload = JSON.parse(event.data);
        } catch {
          return;
        }
        if (payload?.type === "access_blocked" || payload?.blocked === true) {
          markBlocked(payload.reason || BLOCKED_MESSAGE);
        }
      };
      socket.onclose = (event) => {
        if (!active) return;
        if (event.code === 4403) {
          markBlocked();
          return;
        }
        retry = window.setTimeout(connect, 3000);
      };
      socket.onerror = () => socket.close();
    };

    connect();
    return () => {
      active = false;
      window.clearTimeout(retry);
      if (socket) socket.close();
    };
  }, [blocked, markBlocked]);

  if (blocked) {
    return (
      <main
        role="alert"
        style={{
          minHeight: "100vh",
          display: "grid",
          placeItems: "center",
          padding: "24px",
          background: "#0f172a",
          color: "#f8fafc",
          fontFamily: "system-ui, -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif",
        }}
      >
        <section
          style={{
            maxWidth: "560px",
            width: "100%",
            padding: "36px",
            borderRadius: "18px",
            border: "1px solid #334155",
            background: "#111c32",
            boxShadow: "0 24px 60px rgba(0, 0, 0, 0.35)",
          }}
        >
          <div style={{ color: "#f87171", fontSize: "12px", fontWeight: 800, letterSpacing: "0.16em" }}>
            ACCESS DENIED
          </div>
          <h1 style={{ margin: "12px 0", fontSize: "30px" }}>Access blocked</h1>
          <p style={{ margin: "0 0 14px", lineHeight: 1.6, color: "#e2e8f0" }}>{reason}</p>
          <p style={{ margin: 0, lineHeight: 1.6, color: "#94a3b8", fontSize: "14px" }}>
            This device cannot continue using the application. Access status is checked every 4 seconds;
            the page will restore automatically once access is allowed again.
          </p>
        </section>
      </main>
    );
  }

  return children;
}
