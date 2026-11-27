export async function onRequestPost(context) {
  const { request, env } = context;

  try {
    const store = env.VIDEO_STORE;
    if (!store) {
      return Response.json(
        { error: "Falta vincular el KV Namespace VIDEO_STORE en Cloudflare." },
        { status: 500 }
      );
    }

    const body = await request.json();
    const { action } = body;
    const ADMIN_PASS = env.ADMIN_PASSWORD || "admin1234";

    // --- 1. CLIENTES ---
    if (action === "login") {
      const { username, password, deviceId } = body;
      const user = await store.get(`user:${username}`, { type: "json" });

      if (!user || user.password !== password) {
        return Response.json({ error: "Usuario o contraseña incorrectos." }, { status: 401 });
      }

      const now = Date.now();
      if (now > user.expiresAt) {
        await store.delete(`user:${username}`);
        return Response.json({ error: "Tu acceso ha caducado." }, { status: 403 });
      }

      const isOtherDevice = user.deviceId && deviceId && user.deviceId !== deviceId;
      if (user.activeToken && (now - user.lastPing < 45000) && isOtherDevice) {
        return Response.json({ error: "Esta cuenta ya está abierta en otro dispositivo." }, { status: 409 });
      }

      const config = await store.get("config", { type: "json" });
      if (!config || !config.videoUrl) {
        return Response.json({ error: "Aún no hay ningún vídeo configurado." }, { status: 404 });
      }

      const token = crypto.randomUUID();
      user.activeToken = token;
      user.deviceId = deviceId || null;
      user.lastPing = now;
      user.sessionStartedAt = now;
      user.screenInfo = {
        state: "Viendo pantalla activa",
        videoPos: "Iniciando...",
        device: "-",
        capturedAt: new Date().toLocaleTimeString("es-ES"),
        snapshot: null
      };
      await store.put(`user:${username}`, JSON.stringify(user));

      return Response.json({
        token,
        expiresAt: user.expiresAt,
        videoUrl: config.videoUrl
      });
    }

    if (action === "heartbeat") {
      const { username, token, deviceId, screenInfo } = body;
      const user = await store.get(`user:${username}`, { type: "json" });

      if (!user || Date.now() > user.expiresAt) {
        if (user) await store.delete(`user:${username}`);
        return Response.json({ valid: false, reason: "Tu tiempo de acceso ha caducado." }, { status: 403 });
      }

      if (user.activeToken && user.activeToken !== token && user.deviceId !== deviceId) {
        return Response.json({ valid: false, reason: "Se ha iniciado sesión en otro dispositivo." }, { status: 409 });
      }

      user.activeToken = token;
      user.lastPing = Date.now();
      if (screenInfo) {
        user.screenInfo = screenInfo;
      }
      await store.put(`user:${username}`, JSON.stringify(user));
      return Response.json({ valid: true });
    }

    if (action === "logout") {
      const { username, token } = body;
      const user = await store.get(`user:${username}`, { type: "json" });
      if (user && user.activeToken === token) {
        user.activeToken = null;
        user.lastPing = 0;
        await store.put(`user:${username}`, JSON.stringify(user));
      }
      return Response.json({ ok: true });
    }

    // --- 2. ADMINISTRADOR ---
    if (body.adminPass !== ADMIN_PASS) {
      return Response.json({ error: "Contraseña de administrador incorrecta." }, { status: 401 });
    }

    if (action === "admin_get") {
      const config = (await store.get("config", { type: "json" })) || { videoUrl: "" };
      const listResult = await store.list({ prefix: "user:" });
      const users = [];

      for (const item of listResult.keys) {
        const u = await store.get(item.name, { type: "json" });
        if (u) users.push({ username: item.name.replace("user:", ""), ...u });
      }

      return Response.json({ videoUrl: config.videoUrl, users });
    }

    if (action === "admin_set_video") {
      await store.put("config", JSON.stringify({ videoUrl: body.videoUrl }));
      return Response.json({ ok: true });
    }

    if (action === "admin_create_user") {
      const { username, password, minutes } = body;
      await store.put(`user:${username}`, JSON.stringify({
        password,
        expiresAt: Date.now() + minutes * 60 * 1000,
        activeToken: null,
        deviceId: null,
        lastPing: 0,
        screenInfo: null
      }));
      return Response.json({ ok: true });
    }

    if (action === "admin_delete_user") {
      await store.delete(`user:${body.username}`);
      return Response.json({ ok: true });
    }

    return Response.json({ error: "Acción no válida" }, { status: 400 });
  } catch (err) {
    return Response.json({ error: "Error interno: " + err.message }, { status: 500 });
  }
}
