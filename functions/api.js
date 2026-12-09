const memoryLiveFrames = (globalThis.__LIVE_FRAMES__ = globalThis.__LIVE_FRAMES__ || new Map());
let memoryWatchUntil = 0;

async function setLiveFrame(username, data) {
  memoryLiveFrames.set(username, data);
  try {
    const cache = caches.default;
    const req = new Request(`https://live-internal.local/frame/${encodeURIComponent(username)}`);
    await cache.put(
      req,
      new Response(JSON.stringify(data), {
        headers: { "Content-Type": "application/json", "Cache-Control": "max-age=15" }
      })
    );
  } catch (e) {}
}

async function getLiveFrame(username) {
  const mem = memoryLiveFrames.get(username);
  if (mem && Date.now() - mem.updatedAt < 15000) return mem;
  try {
    const cache = caches.default;
    const req = new Request(`https://live-internal.local/frame/${encodeURIComponent(username)}`);
    const res = await cache.match(req);
    if (res) {
      const parsed = await res.json();
      if (parsed && Date.now() - parsed.updatedAt < 15000) {
        memoryLiveFrames.set(username, parsed);
        return parsed;
      }
    }
  } catch (e) {}
  return null;
}

async function setWatchWindow(seconds = 20) {
  const until = Date.now() + seconds * 1000;
  memoryWatchUntil = until;
  try {
    const cache = caches.default;
    const req = new Request("https://live-internal.local/watch-until");
    await cache.put(
      req,
      new Response(String(until), { headers: { "Cache-Control": `max-age=${seconds}` } })
    );
  } catch (e) {}
}

async function isAdminWatching() {
  if (Date.now() < memoryWatchUntil) return true;
  try {
    const cache = caches.default;
    const req = new Request("https://live-internal.local/watch-until");
    const res = await cache.match(req);
    if (res) {
      const until = Number(await res.text());
      if (Date.now() < until) {
        memoryWatchUntil = until;
        return true;
      }
    }
  } catch (e) {}
  return false;
}

async function getAllVideos(store) {
  const list = await store.get("videos", { type: "json" });
  if (Array.isArray(list) && list.length > 0) return list;

  // Compatibilidad con la configuración antigua de un solo vídeo
  const legacyConfig = await store.get("config", { type: "json" });
  if (legacyConfig && legacyConfig.videoUrl) {
    const migrated = [
      {
        id: "vid_default",
        title: "Retransmisión Principal",
        category: "General",
        url: legacyConfig.videoUrl,
        thumbnail: ""
      }
    ];
    await store.put("videos", JSON.stringify(migrated));
    return migrated;
  }
  return [];
}

function filterVideosForUser(allVideos, user) {
  if (!user || user.isSuperAdmin || !Array.isArray(user.allowedVideos)) {
    return allVideos;
  }
  return allVideos.filter(v => user.allowedVideos.includes(v.id));
}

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

    const clientIp =
      request.headers.get("CF-Connecting-IP") ||
      (request.headers.get("X-Forwarded-For") || "").split(",")[0].trim() ||
      "IP-Desconocida";

    const cf = request.cf || {};
    const geoParts = [cf.city, cf.region, cf.country].filter(Boolean);
    const clientLocation = geoParts.length ? geoParts.join(", ") : "Ubicación desconocida";

    const getFormattedNow = () =>
      new Date().toLocaleString("es-ES", {
        timeZone: "Europe/Madrid",
        day: "2-digit",
        month: "2-digit",
        year: "numeric",
        hour: "2-digit",
        minute: "2-digit",
        second: "2-digit"
      });

    // Comprobación inicial de baneo (IP + dispositivo)
    if (action === "check_ban") {
      const { deviceId } = body;
      const bannedIp = await store.get(`ban:${clientIp}`, { type: "json" });
      if (bannedIp) {
        if (deviceId) {
          await store.put(`ban_dev:${deviceId}`, JSON.stringify({ ip: clientIp, username: bannedIp.username || "Desconocido" }));
        }
        return Response.json({ banned: true, message: "Estas baneado compi" }, { status: 403 });
      }
      if (deviceId) {
        const bannedDev = await store.get(`ban_dev:${deviceId}`, { type: "json" });
        if (bannedDev) {
          await store.put(
            `ban:${clientIp}`,
            JSON.stringify({
              ip: clientIp,
              deviceId,
              location: clientLocation,
              username: bannedDev.username || "Desconocido",
              reason: "Intento de evasión con VPN / cambio de IP",
              bannedAt: getFormattedNow()
            })
          );
          return Response.json({ banned: true, message: "Estas baneado compi" }, { status: 403 });
        }
      }
      return Response.json({ banned: false });
    }

    // --- 1. CLIENTES ---
    if (action === "login") {
      const { username, password, deviceId } = body;
      const user = await store.get(`user:${username}`, { type: "json" });
      const isSuperAdmin = Boolean(user && user.isSuperAdmin);
      const isStrikeImmune = Boolean(user && (user.isSuperAdmin || user.isStrikeImmune));

      if (!isSuperAdmin && !isStrikeImmune) {
        if (user && user.isBanned) {
          if (deviceId) {
            await store.put(`ban_dev:${deviceId}`, JSON.stringify({ ip: clientIp, username }));
          }
          await store.put(
            `ban:${clientIp}`,
            JSON.stringify({
              ip: clientIp,
              deviceId: deviceId || null,
              location: clientLocation,
              username,
              reason: "Usuario baneado (intento de acceso con otra IP/VPN)",
              bannedAt: getFormattedNow()
            })
          );
          return Response.json({ error: "Estas baneado compi", banned: true }, { status: 403 });
        }

        const bannedIp = await store.get(`ban:${clientIp}`, { type: "json" });
        if (bannedIp) {
          return Response.json({ error: "Estas baneado compi", banned: true }, { status: 403 });
        }

        if (deviceId) {
          const bannedDev = await store.get(`ban_dev:${deviceId}`, { type: "json" });
          if (bannedDev) {
            await store.put(
              `ban:${clientIp}`,
              JSON.stringify({
                ip: clientIp,
                deviceId,
                location: clientLocation,
                username: username || bannedDev.username || "Desconocido",
                reason: "Dispositivo baneado intentando entrar con VPN",
                bannedAt: getFormattedNow()
              })
            );
            return Response.json({ error: "Estas baneado compi", banned: true }, { status: 403 });
          }
        }
      }

      if (!user || user.password !== password) {
        return Response.json({ error: "Usuario o contraseña incorrectos." }, { status: 401 });
      }

      const now = Date.now();
      const isUnlimited = Boolean(user.isUnlimited || user.expiresAt === null);

      if (!isUnlimited && now > user.expiresAt) {
        await store.delete(`user:${username}`);
        return Response.json({ error: "Tu acceso ha caducado." }, { status: 403 });
      }

      const isOtherDevice = user.deviceId && deviceId && user.deviceId !== deviceId;
      if (user.activeToken && (now - user.lastPing < 65000) && isOtherDevice) {
        return Response.json({ error: "Esta cuenta ya está abierta en otro dispositivo." }, { status: 409 });
      }

      const allVideos = await getAllVideos(store);
      const userVideos = filterVideosForUser(allVideos, user);
      if (!userVideos.length) {
        return Response.json({ error: "No tienes ningún vídeo disponible asignado." }, { status: 404 });
      }

      const token = crypto.randomUUID();
      const formattedNow = getFormattedNow();

      user.activeToken = token;
      user.deviceId = deviceId || null;
      user.lastIp = clientIp;
      user.lastLocation = clientLocation;
      user.lastSeen = formattedNow;
      user.lastPing = now;
      user.sessionStartedAt = now;
      user.screenShareStatus = "none";
      user.screenInfo = {
        state: isSuperAdmin ? "Super Admin (Sin restricciones)" : "Viendo pantalla activa",
        videoTitle: userVideos[0].title,
        videoPos: "En sesión",
        device: "-",
        capturedAt: new Date().toLocaleTimeString("es-ES", { timeZone: "Europe/Madrid" })
      };
      await store.put(`user:${username}`, JSON.stringify(user));

      return Response.json({
        token,
        expiresAt: isUnlimited ? null : user.expiresAt,
        isUnlimited,
        videos: userVideos,
        videoUrl: userVideos[0].url,
        strikes: user.strikes || 0,
        isSuperAdmin,
        isStrikeImmune
      });
    }

    if (action === "heartbeat") {
      const { username, token, deviceId, screenInfo } = body;
      const user = await store.get(`user:${username}`, { type: "json" });

      if (!user) {
        return Response.json({ valid: false, reason: "Tu cuenta ha sido eliminada." }, { status: 403 });
      }

      if (!user.isSuperAdmin && !user.isStrikeImmune) {
        if (user.isBanned) {
          return Response.json({ valid: false, banned: true, reason: "Estas baneado compi" }, { status: 403 });
        }
        const bannedIp = await store.get(`ban:${clientIp}`, { type: "json" });
        if (bannedIp) {
          return Response.json({ valid: false, banned: true, reason: "Estas baneado compi" }, { status: 403 });
        }
        if (deviceId) {
          const bannedDev = await store.get(`ban_dev:${deviceId}`, { type: "json" });
          if (bannedDev) {
            return Response.json({ valid: false, banned: true, reason: "Estas baneado compi" }, { status: 403 });
          }
        }
      }

      const isUnlimited = Boolean(user.isUnlimited || user.expiresAt === null);
      if (!isUnlimited && Date.now() > user.expiresAt) {
        await store.delete(`user:${username}`);
        return Response.json({ valid: false, reason: "Tu tiempo de acceso ha caducado." }, { status: 403 });
      }

      if (user.activeToken && user.activeToken !== token && user.deviceId !== deviceId) {
        return Response.json({ valid: false, reason: "Se ha iniciado sesión en otro dispositivo." }, { status: 409 });
      }

      const now = Date.now();
      const titleChanged = screenInfo && user.screenInfo && screenInfo.videoTitle !== user.screenInfo.videoTitle;
      if (now - (user.lastPing || 0) >= 35000 || user.lastIp !== clientIp || titleChanged) {
        user.activeToken = token;
        user.lastIp = clientIp;
        user.lastLocation = clientLocation;
        user.lastSeen = getFormattedNow();
        user.lastPing = now;
        if (screenInfo) {
          user.screenInfo = {
            state: screenInfo.state,
            videoTitle: screenInfo.videoTitle || "-",
            videoPos: screenInfo.videoPos,
            device: screenInfo.device,
            capturedAt: screenInfo.capturedAt
          };
        }
        await store.put(`user:${username}`, JSON.stringify(user));
      }

      const watching = await isAdminWatching();
      const allVideos = await getAllVideos(store);
      const userVideos = filterVideosForUser(allVideos, user);

      return Response.json({
        valid: true,
        isSuperAdmin: Boolean(user.isSuperAdmin),
        isStrikeImmune: Boolean(user.isSuperAdmin || user.isStrikeImmune),
        isUnlimited,
        expiresAt: isUnlimited ? null : user.expiresAt,
        liveStream: watching,
        screenShareStatus: user.screenShareStatus || "none",
        videos: userVideos
      });
    }

    if (action === "screen_share_response") {
      const { username, token, status } = body;
      const user = await store.get(`user:${username}`, { type: "json" });
      if (user && user.activeToken === token) {
        user.screenShareStatus = status;
        await store.put(`user:${username}`, JSON.stringify(user));
      }
      return Response.json({ ok: true });
    }

    if (action === "live_frame") {
      const { username, token, frame, videoTitle, videoPos, state, capturedAt, isFullScreen } = body;
      const watching = await isAdminWatching();
      if (!watching && !isFullScreen) {
        return Response.json({ ok: true, liveStream: false });
      }

      if (username && token && frame) {
        await setLiveFrame(username, {
          frame,
          videoTitle: videoTitle || "-",
          videoPos: videoPos || "-",
          state: state || "En directo",
          isFullScreen: Boolean(isFullScreen),
          capturedAt: capturedAt || new Date().toLocaleTimeString("es-ES", { timeZone: "Europe/Madrid" }),
          updatedAt: Date.now()
        });
      }

      return Response.json({ ok: true, liveStream: watching });
    }

    if (action === "strike") {
      const { username, token, deviceId } = body;
      const strikeKey = `strikes:${clientIp}`;
      const currentIpStrikes = (await store.get(strikeKey, { type: "json" })) || { count: 0 };
      const formattedNow = getFormattedNow();

      let user = null;
      let userStrikes = 0;

      if (username) {
        user = await store.get(`user:${username}`, { type: "json" });
        if (user && (user.isSuperAdmin || user.isStrikeImmune)) {
          return Response.json({ banned: false, immune: true, strikes: 0, ip: clientIp });
        }
        if (user) {
          userStrikes = (user.strikes || 0) + 1;
          user.strikes = userStrikes;
          user.lastStrikeAt = formattedNow;
          user.lastIp = clientIp;
          user.lastLocation = clientLocation;
          user.lastSeen = formattedNow;
          user.screenShareStatus = "none";
          if (!token || user.activeToken === token) {
            user.activeToken = null;
            user.lastPing = 0;
          }
        }
      }

      const finalCount = Math.max(currentIpStrikes.count + 1, userStrikes);

      if (finalCount >= 3) {
        const activeDevId = deviceId || (user && user.deviceId) || null;
        if (user) {
          user.isBanned = true;
          user.strikes = 3;
          await store.put(`user:${username}`, JSON.stringify(user));
        }
        await store.put(
          `ban:${clientIp}`,
          JSON.stringify({
            ip: clientIp,
            deviceId: activeDevId,
            location: clientLocation,
            username: username || "Desconocido",
            reason: "3 intentos de captura (Usuario + IP + Dispositivo baneados)",
            bannedAt: formattedNow
          })
        );
        if (activeDevId) {
          await store.put(
            `ban_dev:${activeDevId}`,
            JSON.stringify({ ip: clientIp, username: username || "Desconocido", bannedAt: formattedNow })
          );
        }
        await store.delete(strikeKey);
        return Response.json({ banned: true, strikes: finalCount, ip: clientIp });
      } else {
        if (user) {
          await store.put(`user:${username}`, JSON.stringify(user));
        }
        await store.put(
          strikeKey,
          JSON.stringify({
            ip: clientIp,
            location: clientLocation,
            count: finalCount,
            lastUser: username || "Desconocido",
            updatedAt: formattedNow
          })
        );
        return Response.json({ banned: false, strikes: finalCount, ip: clientIp });
      }
    }

    if (action === "logout") {
      const { username, token } = body;
      const user = await store.get(`user:${username}`, { type: "json" });
      if (user && user.activeToken === token) {
        user.activeToken = null;
        user.lastLocation = clientLocation;
        user.lastSeen = getFormattedNow();
        user.lastPing = 0;
        user.screenShareStatus = "none";
        await store.put(`user:${username}`, JSON.stringify(user));
      }
      memoryLiveFrames.delete(username);
      return Response.json({ ok: true });
    }

    // --- 2. ADMINISTRADOR ---
    if (body.adminPass !== ADMIN_PASS) {
      return Response.json({ error: "Contraseña de administrador incorrecta." }, { status: 401 });
    }

    if (action === "admin_request_screen") {
      const { username, mode } = body;
      const user = await store.get(`user:${username}`, { type: "json" });
      if (!user) return Response.json({ error: "Usuario no encontrado." }, { status: 404 });
      user.screenShareStatus = mode === "requested" ? "requested" : "none";
      await store.put(`user:${username}`, JSON.stringify(user));
      return Response.json({ ok: true, screenShareStatus: user.screenShareStatus });
    }

    if (action === "admin_live_poll") {
      const { usernames } = body;
      await setWatchWindow(20);
      const streams = {};
      if (Array.isArray(usernames)) {
        await Promise.all(
          usernames.map(async u => {
            const liveData = await getLiveFrame(u);
            if (liveData) streams[u] = liveData;
          })
        );
      }
      return Response.json({ streams });
    }

    if (action === "admin_get") {
      await setWatchWindow(20);
      const videos = await getAllVideos(store);
      const listUsers = await store.list({ prefix: "user:" });
      const users = [];
      for (const item of listUsers.keys) {
        const u = await store.get(item.name, { type: "json" });
        if (u) users.push({ username: item.name.replace("user:", ""), ...u });
      }

      const listBans = await store.list({ prefix: "ban:" });
      const bans = [];
      for (const item of listBans.keys) {
        const b = await store.get(item.name, { type: "json" });
        if (b) bans.push(b);
      }

      const listStrikes = await store.list({ prefix: "strikes:" });
      const strikes = [];
      for (const item of listStrikes.keys) {
        const s = await store.get(item.name, { type: "json" });
        if (s) strikes.push({ ip: item.name.replace("strikes:", ""), ...s });
      }

      return Response.json({ videos, users, bans, strikes });
    }

    if (action === "admin_add_video") {
      const { title, category, url, thumbnail } = body;
      if (!title || !url) {
        return Response.json({ error: "Título y enlace del vídeo son obligatorios." }, { status: 400 });
      }
      const videos = await getAllVideos(store);
      videos.push({
        id: "vid_" + Date.now().toString(36) + Math.random().toString(36).slice(2, 6),
        title: title.trim(),
        category: (category || "General").trim(),
        url: url.trim(),
        thumbnail: (thumbnail || "").trim()
      });
      await store.put("videos", JSON.stringify(videos));
      return Response.json({ ok: true, videos });
    }

    if (action === "admin_delete_video") {
      const { id } = body;
      const videos = await getAllVideos(store);
      const updated = videos.filter(v => v.id !== id);
      await store.put("videos", JSON.stringify(updated));
      return Response.json({ ok: true, videos: updated });
    }

    if (action === "admin_move_video") {
      const { id, direction } = body;
      const videos = await getAllVideos(store);
      const idx = videos.findIndex(v => v.id === id);
      if (idx !== -1) {
        const target = direction === "up" ? idx - 1 : idx + 1;
        if (target >= 0 && target < videos.length) {
          const temp = videos[idx];
          videos[idx] = videos[target];
          videos[target] = temp;
          await store.put("videos", JSON.stringify(videos));
        }
      }
      return Response.json({ ok: true, videos });
    }

    if (action === "admin_create_user") {
      const { username, password, minutes, isSuperAdmin, isUnlimited, isStrikeImmune, allowedVideos } = body;
      const unlimited = Boolean(isUnlimited);
      await store.put(
        `user:${username}`,
        JSON.stringify({
          password,
          isSuperAdmin: Boolean(isSuperAdmin),
          isStrikeImmune: Boolean(isStrikeImmune),
          isUnlimited: unlimited,
          allowedVideos: Array.isArray(allowedVideos) ? allowedVideos : null,
          isBanned: false,
          screenShareStatus: "none",
          strikes: 0,
          expiresAt: unlimited ? null : Date.now() + minutes * 60 * 1000,
          activeToken: null,
          deviceId: null,
          lastIp: null,
          lastLocation: null,
          lastSeen: null,
          lastPing: 0,
          screenInfo: null
        })
      );
      return Response.json({ ok: true });
    }

    if (action === "admin_set_user_videos") {
      const { username, allowedVideos } = body;
      const user = await store.get(`user:${username}`, { type: "json" });
      if (!user) return Response.json({ error: "Usuario no encontrado." }, { status: 404 });
      user.allowedVideos = Array.isArray(allowedVideos) ? allowedVideos : null;
      await store.put(`user:${username}`, JSON.stringify(user));
      return Response.json({ ok: true });
    }

    if (action === "admin_toggle_unlimited") {
      const { username } = body;
      const user = await store.get(`user:${username}`, { type: "json" });
      if (!user) return Response.json({ error: "Usuario no encontrado." }, { status: 404 });
      const nextUnlimited = !(user.isUnlimited || user.expiresAt === null);
      user.isUnlimited = nextUnlimited;
      user.expiresAt = nextUnlimited ? null : Date.now() + 60 * 60 * 1000;
      await store.put(`user:${username}`, JSON.stringify(user));
      return Response.json({ ok: true, isUnlimited: nextUnlimited });
    }

    if (action === "admin_toggle_super") {
      const { username } = body;
      const user = await store.get(`user:${username}`, { type: "json" });
      if (!user) return Response.json({ error: "Usuario no encontrado." }, { status: 404 });
      user.isSuperAdmin = !user.isSuperAdmin;
      await store.put(`user:${username}`, JSON.stringify(user));
      return Response.json({ ok: true, isSuperAdmin: user.isSuperAdmin });
    }

    if (action === "admin_toggle_immune") {
      const { username } = body;
      const user = await store.get(`user:${username}`, { type: "json" });
      if (!user) return Response.json({ error: "Usuario no encontrado." }, { status: 404 });
      user.isStrikeImmune = !user.isStrikeImmune;
      await store.put(`user:${username}`, JSON.stringify(user));
      return Response.json({ ok: true, isStrikeImmune: user.isStrikeImmune });
    }

    if (action === "admin_ban_user") {
      const { username } = body;
      const user = await store.get(`user:${username}`, { type: "json" });
      if (!user) return Response.json({ error: "Usuario no encontrado." }, { status: 404 });
      if (user.isSuperAdmin || user.isStrikeImmune) {
        return Response.json({ error: "No se puede banear a un usuario con MODO ANTI STRIKE o Super Admin." }, { status: 400 });
      }
      const formattedNow = getFormattedNow();
      user.isBanned = true;
      user.strikes = 3;
      user.activeToken = null;
      user.lastPing = 0;
      user.screenShareStatus = "none";
      user.lastStrikeAt = `${formattedNow} (Baneado por Admin)`;
      await store.put(`user:${username}`, JSON.stringify(user));

      if (user.lastIp) {
        await store.put(
          `ban:${user.lastIp}`,
          JSON.stringify({
            ip: user.lastIp,
            deviceId: user.deviceId || null,
            location: user.lastLocation || "Ubicación desconocida",
            username,
            reason: "Baneado manualmente por administrador (Usuario + IP + Dispositivo)",
            bannedAt: formattedNow
          })
        );
        await store.delete(`strikes:${user.lastIp}`);
      }
      if (user.deviceId) {
        await store.put(`ban_dev:${user.deviceId}`, JSON.stringify({ ip: user.lastIp || "-", username, bannedAt: formattedNow }));
      }
      return Response.json({ ok: true });
    }

    if (action === "admin_add_strike") {
      const { username } = body;
      const user = await store.get(`user:${username}`, { type: "json" });
      if (!user) return Response.json({ error: "Usuario no encontrado." }, { status: 404 });
      if (user.isSuperAdmin || user.isStrikeImmune) {
        return Response.json({ error: "Este usuario tiene el MODO ANTI STRIKE activado." }, { status: 400 });
      }

      const formattedNow = getFormattedNow();
      const nextStrikes = Math.min(3, (user.strikes || 0) + 1);
      user.strikes = nextStrikes;
      user.lastStrikeAt = `${formattedNow} (Manual por Admin)`;

      if (nextStrikes >= 3) {
        user.isBanned = true;
        user.activeToken = null;
        user.lastPing = 0;
        user.screenShareStatus = "none";

        if (user.lastIp) {
          await store.put(
            `ban:${user.lastIp}`,
            JSON.stringify({
              ip: user.lastIp,
              deviceId: user.deviceId || null,
              location: user.lastLocation || "Ubicación desconocida",
              username,
              reason: "3 strikes alcanzados (Usuario + IP + Dispositivo)",
              bannedAt: formattedNow
            })
          );
          await store.delete(`strikes:${user.lastIp}`);
        }
        if (user.deviceId) {
          await store.put(`ban_dev:${user.deviceId}`, JSON.stringify({ ip: user.lastIp || "-", username, bannedAt: formattedNow }));
        }
      } else if (user.lastIp) {
        await store.put(
          `strikes:${user.lastIp}`,
          JSON.stringify({
            ip: user.lastIp,
            location: user.lastLocation || "Ubicación desconocida",
            count: nextStrikes,
            lastUser: username,
            updatedAt: formattedNow
          })
        );
      }

      await store.put(`user:${username}`, JSON.stringify(user));
      return Response.json({ ok: true, strikes: nextStrikes });
    }

    if (action === "admin_remove_strike") {
      const { username } = body;
      const user = await store.get(`user:${username}`, { type: "json" });
      if (!user) return Response.json({ error: "Usuario no encontrado." }, { status: 404 });

      const nextStrikes = Math.max(0, (user.strikes || 0) - 1);
      user.strikes = nextStrikes;
      user.isBanned = false;
      if (nextStrikes === 0) user.lastStrikeAt = null;

      if (user.deviceId) await store.delete(`ban_dev:${user.deviceId}`);
      if (user.lastIp) {
        await store.delete(`ban:${user.lastIp}`);
        if (nextStrikes === 0) {
          await store.delete(`strikes:${user.lastIp}`);
        } else {
          await store.put(
            `strikes:${user.lastIp}`,
            JSON.stringify({
              ip: user.lastIp,
              location: user.lastLocation || "Ubicación desconocida",
              count: nextStrikes,
              lastUser: username,
              updatedAt: getFormattedNow()
            })
          );
        }
      }

      await store.put(`user:${username}`, JSON.stringify(user));
      return Response.json({ ok: true, strikes: nextStrikes });
    }

    if (action === "admin_reset_user_strikes") {
      const { username } = body;
      const user = await store.get(`user:${username}`, { type: "json" });
      if (user) {
        user.strikes = 0;
        user.isBanned = false;
        user.lastStrikeAt = null;
        if (user.deviceId) await store.delete(`ban_dev:${user.deviceId}`);
        if (user.lastIp) {
          await store.delete(`strikes:${user.lastIp}`);
          await store.delete(`ban:${user.lastIp}`);
        }
        await store.put(`user:${username}`, JSON.stringify(user));
      }
      return Response.json({ ok: true });
    }

    if (action === "admin_delete_user") {
      await store.delete(`user:${body.username}`);
      memoryLiveFrames.delete(body.username);
      return Response.json({ ok: true });
    }

    if (action === "admin_unban_ip") {
      const banData = await store.get(`ban:${body.ip}`, { type: "json" });
      if (banData && banData.deviceId) await store.delete(`ban_dev:${banData.deviceId}`);
      if (banData && banData.username) {
        const user = await store.get(`user:${banData.username}`, { type: "json" });
        if (user) {
          user.strikes = 0;
          user.isBanned = false;
          user.lastStrikeAt = null;
          if (user.deviceId) await store.delete(`ban_dev:${user.deviceId}`);
          await store.put(`user:${banData.username}`, JSON.stringify(user));
        }
      }
      await store.delete(`ban:${body.ip}`);
      await store.delete(`strikes:${body.ip}`);
      return Response.json({ ok: true });
    }

    return Response.json({ error: "Acción no válida" }, { status: 400 });
  } catch (err) {
    return Response.json({ error: "Error interno: " + err.message }, { status: 500 });
  }
}
