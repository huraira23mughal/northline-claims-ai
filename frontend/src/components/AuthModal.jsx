import React, { useEffect, useRef, useState } from "react";

function MotionBackground3D() {
  const canvasRef = useRef(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return undefined;
    const ctx = canvas.getContext("2d");
    if (!ctx) return undefined;

    const reducedMotion =
      typeof window !== "undefined" &&
      window.matchMedia &&
      window.matchMedia("(prefers-reduced-motion: reduce)").matches;

    let width = (canvas.width = window.innerWidth);
    let height = (canvas.height = window.innerHeight);
    let animId = 0;
    let mouseX = 0;
    let mouseY = 0;

    // 3D floating parcel-network nodes + rotating wireframe cubes in perspective
    const NODE_COUNT = 58;
    const nodes = Array.from({ length: NODE_COUNT }, (_, i) => ({
      x: (Math.sin(i * 12.9898) * 43758.5453 % 1 - 0.5) * 1400,
      y: (Math.sin(i * 78.233) * 24634.6345 % 1 - 0.5) * 900,
      z: ((i / NODE_COUNT) * 900) + 120,
      vx: ((i % 5) - 2) * 0.14,
      vy: (((i + 2) % 5) - 2) * 0.12,
      vz: -0.55 - (i % 3) * 0.25,
      accent: i % 4 === 0,
    }));

    const CUBE_VERTS = [
      [-1, -1, -1], [1, -1, -1], [1, 1, -1], [-1, 1, -1],
      [-1, -1, 1], [1, -1, 1], [1, 1, 1], [-1, 1, 1],
    ];
    const CUBE_EDGES = [
      [0, 1], [1, 2], [2, 3], [3, 0],
      [4, 5], [5, 6], [6, 7], [7, 4],
      [0, 4], [1, 5], [2, 6], [3, 7],
    ];

    const cubes = [
      { cx: -320, cy: -110, cz: 460, size: 92, rx: 0.4, ry: 0.8, sx: 0.0045, sy: 0.0065, mint: true },
      { cx: 340, cy: 150, cz: 520, size: 115, rx: 1.1, ry: 0.2, sx: -0.0035, sy: 0.005, mint: false },
      { cx: -120, cy: 240, cz: 660, size: 70, rx: 0.2, ry: 1.4, sx: 0.005, sy: -0.004, mint: true },
    ];

    function onResize() {
      width = canvas.width = window.innerWidth;
      height = canvas.height = window.innerHeight;
    }
    function onPointerMove(e) {
      mouseX = (e.clientX / Math.max(width, 1) - 0.5) * 90;
      mouseY = (e.clientY / Math.max(height, 1) - 0.5) * 60;
    }

    window.addEventListener("resize", onResize);
    window.addEventListener("pointermove", onPointerMove);

    const focal = 520;

    function project(x, y, z) {
      const safeZ = Math.max(40, z);
      const scale = focal / safeZ;
      return {
        sx: width / 2 + (x - mouseX) * scale,
        sy: height / 2 + (y - mouseY) * scale,
        scale,
      };
    }

    function drawFrame() {
      // Matte-black Plasmaone radial depth background
      const grad = ctx.createRadialGradient(
        width * 0.35,
        height * 0.3,
        60,
        width * 0.5,
        height * 0.5,
        Math.max(width, height) * 0.85
      );
      grad.addColorStop(0, "#1c2220");
      grad.addColorStop(0.45, "#101211");
      grad.addColorStop(1, "#080808");
      ctx.fillStyle = grad;
      ctx.fillRect(0, 0, width, height);

      // Subtle 3D perspective floor grid
      ctx.strokeStyle = "rgba(124, 201, 176, 0.07)";
      ctx.lineWidth = 1;
      for (let gx = -900; gx <= 900; gx += 150) {
        const p1 = project(gx, 320, 140);
        const p2 = project(gx, 320, 1050);
        ctx.beginPath();
        ctx.moveTo(p1.sx, p1.sy);
        ctx.lineTo(p2.sx, p2.sy);
        ctx.stroke();
      }
      for (let gz = 160; gz <= 1020; gz += 120) {
        const p1 = project(-900, 320, gz);
        const p2 = project(900, 320, gz);
        ctx.beginPath();
        ctx.moveTo(p1.sx, p1.sy);
        ctx.lineTo(p2.sx, p2.sy);
        ctx.stroke();
      }

      // 3D rotating wireframe parcel cubes
      for (const cube of cubes) {
        if (!reducedMotion) {
          cube.rx += cube.sx;
          cube.ry += cube.sy;
        }
        const cosX = Math.cos(cube.rx);
        const sinX = Math.sin(cube.rx);
        const cosY = Math.cos(cube.ry);
        const sinY = Math.sin(cube.ry);

        const projected = CUBE_VERTS.map(([vx, vy, vz]) => {
          const x1 = vx * cosY - vz * sinY;
          const z1 = vx * sinY + vz * cosY;
          const y2 = vy * cosX - z1 * sinX;
          const z2 = vy * sinX + z1 * cosX;
          return project(
            cube.cx + x1 * cube.size,
            cube.cy + y2 * cube.size,
            cube.cz + z2 * cube.size
          );
        });

        ctx.strokeStyle = cube.mint ? "rgba(124, 201, 176, 0.28)" : "rgba(234, 234, 231, 0.14)";
        ctx.lineWidth = 1.4;
        for (const [a, b] of CUBE_EDGES) {
          ctx.beginPath();
          ctx.moveTo(projected[a].sx, projected[a].sy);
          ctx.lineTo(projected[b].sx, projected[b].sy);
          ctx.stroke();
        }
      }

      // 3D starfield / parcel nodes + proximity links
      const projectedNodes = [];
      for (const n of nodes) {
        if (!reducedMotion) {
          n.x += n.vx;
          n.y += n.vy;
          n.z += n.vz;
          if (n.z < 70) n.z = 1020;
          if (n.x < -750 || n.x > 750) n.vx *= -1;
          if (n.y < -480 || n.y > 480) n.vy *= -1;
        }
        const p = project(n.x, n.y, n.z);
        projectedNodes.push({ ...p, z: n.z, accent: n.accent });
      }

      for (let i = 0; i < projectedNodes.length; i++) {
        const a = projectedNodes[i];
        for (let j = i + 1; j < projectedNodes.length; j++) {
          const b = projectedNodes[j];
          const dx = a.sx - b.sx;
          const dy = a.sy - b.sy;
          const dist = Math.hypot(dx, dy);
          if (dist < 135) {
            const alpha = (1 - dist / 135) * 0.22;
            ctx.strokeStyle = `rgba(124, 201, 176, ${alpha.toFixed(3)})`;
            ctx.lineWidth = 1;
            ctx.beginPath();
            ctx.moveTo(a.sx, a.sy);
            ctx.lineTo(b.sx, b.sy);
            ctx.stroke();
          }
        }
      }

      for (const p of projectedNodes) {
        const radius = Math.max(1.2, Math.min(4.2, p.scale * 2.4));
        const alpha = Math.max(0.15, Math.min(0.9, 1 - p.z / 1100));
        ctx.fillStyle = p.accent
          ? `rgba(124, 201, 176, ${alpha.toFixed(2)})`
          : `rgba(234, 234, 231, ${(alpha * 0.65).toFixed(2)})`;
        ctx.beginPath();
        ctx.arc(p.sx, p.sy, radius, 0, Math.PI * 2);
        ctx.fill();
      }

      if (!reducedMotion) {
        animId = window.requestAnimationFrame(drawFrame);
      }
    }

    drawFrame();

    return () => {
      window.cancelAnimationFrame(animId);
      window.removeEventListener("resize", onResize);
      window.removeEventListener("pointermove", onPointerMove);
    };
  }, []);

  return <canvas ref={canvasRef} className="home-3d-canvas" aria-hidden="true" />;
}

export default function AuthModal({ visible, onAuthenticated }) {
  const [mode, setMode] = useState("login");
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [confirmPw, setConfirmPw] = useState("");
  const [errMsg, setErrMsg] = useState("");
  const [okMsg, setOkMsg] = useState("");

  if (!visible) return null;

  const isSignup = mode === "signup";

  function switchMode(next) {
    setMode(next);
    setErrMsg("");
    setOkMsg("");
  }

  async function handleSubmit(e) {
    e.preventDefault();
    setErrMsg("");
    setOkMsg("");

    if (isSignup) {
      if (password !== confirmPw) {
        setErrMsg("Those two passwords do not match. Please type them again.");
        return;
      }
      try {
        const resp = await fetch("/api/auth/signup", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ username: username.trim(), password }),
        });
        const data = await resp.json();
        if (!resp.ok) {
          setErrMsg(data.error || "Could not create your account. Try a different username or longer password.");
          return;
        }
        setPassword("");
        setConfirmPw("");
        setMode("login");
        setOkMsg("Account created! Now sign in with your username and password.");
      } catch {
        setErrMsg("Could not reach the server. Please make sure it is running and try again.");
      }
      return;
    }

    try {
      const resp = await fetch("/api/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username: username.trim(), password }),
      });
      const data = await resp.json();
      if (!resp.ok) {
        setErrMsg("That username or password did not match. Please check and try again.");
        return;
      }
      setPassword("");
      await onAuthenticated(data.user);
    } catch {
      setErrMsg("Could not reach the server. Please make sure it is running and try again.");
    }
  }

  return (
    <div className="home-3d-page" role="main" aria-labelledby="login-title">
      <MotionBackground3D />

      <div className="home-3d-content">
        <section className="home-hero">
          <div className="home-pill">
            <span aria-hidden="true">✓</span> Private customer details masked automatically
          </div>
          <h1 className="home-title">Northline Parcels Claims Helper</h1>
          <p className="home-subtitle">
            Clear, policy-checked parcel claim decisions — built so staff can verify every payout and spot mistakes at a glance.
          </p>
        </section>

        <form className="login-card" onSubmit={handleSubmit}>
          <div className="brand" style={{ padding: "0 0 14px", borderBottom: "1px solid var(--border)", marginBottom: 16 }}>
            <div className="brand-mark" aria-hidden="true">
              N
            </div>
            <div>
              <div id="login-title" style={{ fontWeight: 700, fontSize: 17, color: "var(--text)" }}>
                Welcome back
              </div>
              <div style={{ fontSize: 13, color: "var(--text-muted)" }}>
                Sign in or create an account to continue
              </div>
            </div>
          </div>

          <div className="segmented" style={{ width: "100%", marginBottom: 16 }}>
            <button
              type="button"
              className={`seg ${!isSignup ? "active" : ""}`}
              style={{ flex: 1 }}
              onClick={() => switchMode("login")}
            >
              Sign in
            </button>
            <button
              type="button"
              className={`seg ${isSignup ? "active" : ""}`}
              style={{ flex: 1 }}
              onClick={() => switchMode("signup")}
            >
              Create account
            </button>
          </div>

          <label className="field" style={{ marginBottom: 12 }}>
            <span>Username</span>
            <input
              className="input"
              autoComplete="username"
              placeholder="Example: sara_claims"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              required
            />
          </label>

          <label className="field" style={{ marginBottom: 12 }}>
            <span>Password</span>
            <input
              type="password"
              className="input"
              autoComplete={isSignup ? "new-password" : "current-password"}
              placeholder={isSignup ? "At least 10 characters" : "Enter your password"}
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              required
            />
          </label>

          {isSignup && (
            <label className="field" style={{ marginBottom: 14 }}>
              <span>Type password again</span>
              <input
                type="password"
                className="input"
                autoComplete="new-password"
                placeholder="At least 10 characters"
                value={confirmPw}
                onChange={(e) => setConfirmPw(e.target.value)}
                required
              />
            </label>
          )}

          {errMsg && (
            <div className="banner banner-error" style={{ marginBottom: 12 }} role="alert">
              {errMsg}
            </div>
          )}
          {okMsg && (
            <div className="banner banner-ok" style={{ marginBottom: 12 }} role="status">
              {okMsg}
            </div>
          )}

          <button type="submit" className="btn btn-primary" style={{ width: "100%", justifyContent: "center", padding: "11px 16px" }}>
            {isSignup ? "Create account" : "Sign in"}
          </button>

          <p className="card-note" style={{ textAlign: "center" }}>
            {isSignup ? (
              <>
                New accounts get <strong>Staff</strong> access automatically. Your password is stored safely scrambled.
              </>
            ) : (
              <>
                Admin login details are set in <code>.env</code> or shown in the startup window.
              </>
            )}
          </p>
        </form>
      </div>
    </div>
  );
}
