
import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
} from "react";

import {
  api,
  clearStoredSession,
  connectSseStream,
  getStoredToken,
  getStoredUser,
  setStoredToken,
  setStoredUser,
} from "../api/client";

import { emptyDb } from "./db";
import { MODEL_METRICS } from "../ml/predict";

const AppContext = createContext(null);

export function AppProvider({ children }) {
  const [db, setDb] = useState(() => emptyDb());
  const [user, setUser] = useState(() => getStoredUser());
  const [needsSetup, setNeedsSetup] = useState(false);
  const [authReady, setAuthReady] = useState(false);

  const [backendInfo, setBackendInfo] = useState({
    ok: false,
    backend: "Connecting...",
    accuracy: MODEL_METRICS.accuracy,
  });

  const [mlMetrics, setMlMetrics] = useState(MODEL_METRICS);
  const [publicOverview, setPublicOverview] = useState(null);
  const [messages, setMessages] = useState([]);
  const [tick, setTick] = useState(0);

  const userRef = useRef(null);
  userRef.current = user;

  // ---------- NOTIFICATIONS ----------

  const flash = useCallback((text, type = "success") => {
    const id = Math.random().toString(36).slice(2);

    setMessages((m) => [...m, { id, text, type }]);

    setTimeout(() => {
      setMessages((m) => m.filter((x) => x.id !== id));
    }, 5000);
  }, []);

  // ---------- PUBLIC DATA ----------

  const refreshPublic = useCallback(async () => {
    try {
      const data = await api.get("/api/public/overview");
      setPublicOverview(data);
    } catch {
      // Ignore public overview errors
    }
  }, []);

  // ---------- REFRESH APPLICATION DATA ----------

  const refreshAll = useCallback(async (activeUser = userRef.current) => {
    if (!activeUser) return;

    try {
      const reqs = [
        api.get("/api/websites"),
        api.get("/api/logs?limit=400"),
        api.get("/api/waf-rules"),
        api.get("/api/blocked-ips"),
        api.get("/api/incidents"),
        api.get("/api/ml/metrics"),
      ];

      if (activeUser.isStaff) {
        reqs.push(
          api.get("/api/admin/users"),
          api.get("/api/admin/audit")
        );
      }

      const results = await Promise.all(reqs);

      const [wRes, lRes, rRes, bRes, iRes, mRes, uRes, aRes] = results;

      setDb((prev) => ({
        ...prev,
        websites: wRes.websites || [],
        logs: lRes.logs || [],
        rules: rRes.rules || [],
        blocked: bRes.blocked || [],
        incidents: iRes.incidents || [],
        users: uRes ? uRes.users : [activeUser],
        audit: aRes ? aRes.audit : prev.audit,
      }));

      if (mRes) {
        setMlMetrics(mRes);
      }
    } catch {
      // Backend unreachable or session expired
    }
  }, []);

  // ---------- INITIAL AUTHENTICATION ----------

  useEffect(() => {
    let active = true;

    (async () => {
      try {
        const [h, setup] = await Promise.all([
          api.get("/api/health"),
          api.get("/api/auth/setup-status"),
        ]);

        if (active) {
          setBackendInfo(h);
          setNeedsSetup(!!setup.needsSetup);
        }
      } catch {
        if (active) {
          setBackendInfo({
            ok: false,
            backend: "Offline",
          });
        }
      }

      await refreshPublic();

      const token = getStoredToken();

      if (token) {
        try {
          const session = await api.get("/api/auth/me");

          if (active) {
            if (session.token) {
              setStoredToken(session.token);
            }

            setStoredUser(session.user);
            setUser(session.user);

            await refreshAll(session.user);
          }
        } catch (err) {
          if (active && err?.status === 401) {
            clearStoredSession();
            setUser(null);
          }
        }
      } else {
        setStoredUser(null);

        if (active) {
          setUser(null);
        }
      }

      if (active) {
        setAuthReady(true);
      }
    })();

    return () => {
      active = false;
    };
  }, [refreshAll, refreshPublic]);

  // ---------- LIVE SSE CONNECTION ----------

  useEffect(() => {
    const token = getStoredToken();

    if (!user || !token) return undefined;

    const closeSse = connectSseStream(token, {
      onFlow: (payload) => {
        if (payload?.log) {
          setDb((prev) => ({
            ...prev,
            logs: [payload.log, ...prev.logs].slice(0, 450),
          }));
        }
      },

      onIncident: (inc) => {
        if (inc) {
          flash(
            `Incident ${inc.code}: ${inc.title}`,
            "warning"
          );

          refreshAll();
        }
      },
    });

    return () => closeSse();
  }, [user, flash, refreshAll]);

  // ---------- AUTOMATIC DATA REFRESH ----------

  useEffect(() => {
    const timer = setInterval(() => {
      setTick((n) => n + 1);

      refreshPublic();

      if (userRef.current) {
        refreshAll(userRef.current);
      }
    }, 3000);

    return () => clearInterval(timer);
  }, [refreshAll, refreshPublic]);

  // ---------- LONG-LIVED SESSION REFRESH ----------

  useEffect(() => {
    if (!user) return undefined;

    const refreshSession = async () => {
      try {
        const session = await api.get("/api/auth/me");

        if (session.token) {
          setStoredToken(session.token);
        }

        if (session.user) {
          setStoredUser(session.user);
          setUser(session.user);
        }
      } catch (err) {
        if (err?.status === 401) {
          clearStoredSession();
          setUser(null);
          setDb(emptyDb());
        }
      }
    };

    const timer = setInterval(
      refreshSession,
      12 * 60 * 60 * 1000
    );

    return () => clearInterval(timer);
  }, [user?.id]);

  // ---------- AUTH ----------

  const setupAdmin = useCallback(
    async ({ username, email, password }) => {
      const { token, user: u } = await api.post(
        "/api/auth/setup",
        { username, email, password }
      );

      setStoredToken(token);
      setStoredUser(u);
      setNeedsSetup(false);
      setUser(u);

      await refreshAll(u);

      return u;
    },
    [refreshAll]
  );

  const login = useCallback(
    async (username, password) => {
      try {
        const { token, user: u } = await api.post(
          "/api/auth/login",
          { username, password }
        );

        setStoredToken(token);
        setStoredUser(u);
        setUser(u);

        await refreshAll(u);

        return u;
      } catch {
        return null;
      }
    },
    [refreshAll]
  );

  // Google authentication
  const loginWithGoogle = useCallback(
    async (credential) => {
      const { token, user: u } = await api.post(
        "/api/auth/google",
        { credential }
      );

      setStoredToken(token);
      setStoredUser(u);
      setUser(u);

      await refreshAll(u);

      return u;
    },
    [refreshAll]
  );

  const register = useCallback(
    async ({ username, email, password }) => {
      const { token, user: u } = await api.post(
        "/api/auth/register",
        { username, email, password }
      );

      setStoredToken(token);
      setStoredUser(u);
      setUser(u);

      await refreshAll(u);

      return u;
    },
    [refreshAll]
  );

  // ---------- LOGOUT ----------

  const logout = useCallback(() => {
    clearStoredSession();
    setUser(null);
    setDb(emptyDb());
  }, []);

  // ---------- PROFILE ----------

  const updateProfile = useCallback(async (patch) => {
    const { user: u } = await api.put(
      "/api/auth/profile",
      patch
    );

    setStoredUser(u);
    setUser(u);

    return u;
  }, []);

  const changePassword = useCallback(
    async (currentPassword, newPassword) => {
      return api.post("/api/auth/password", {
        currentPassword,
        newPassword,
      });
    },
    []
  );

  // ---------- WEBSITES ----------

  const addWebsite = useCallback(
    async ({ name, url, description }) => {
      const { website } = await api.post(
        "/api/websites",
        { name, url, description }
      );

      await refreshAll();

      return website;
    },
    [refreshAll]
  );

  const updateWebsite = useCallback(
    async (id, patch, audit) => {
      const payload = { ...patch };

      if (audit) {
        payload.auditAction = audit[0];
        payload.auditDetails = audit[1];
      }

      const { website } = await api.patch(
        `/api/websites/${id}`,
        payload
      );

      await refreshAll();

      return website;
    },
    [refreshAll]
  );

  const deleteWebsite = useCallback(
    async (id) => {
      await api.del(`/api/websites/${id}`);
      await refreshAll();
    },
    [refreshAll]
  );

  const verifyWebsite = useCallback(
    async (id) => {
      const res = await api.post(
        `/api/websites/${id}/verify`
      );

      await refreshAll();

      return [res.ok, res.message];
    },
    [refreshAll]
  );

  const probeWebsite = useCallback(
    async (id) => {
      const res = await api.post(
        `/api/websites/${id}/probe`
      );

      await refreshAll();

      return res.probe;
    },
    [refreshAll]
  );

  const testAlert = useCallback(
    async (id) => {
      const res = await api.post(
        `/api/websites/${id}/test-alert`
      );

      await refreshAll();

      return [res.ok, res.message];
    },
    [refreshAll]
  );

  // ---------- WAF & BLOCKS ----------

  const addRule = useCallback(
    async (rule) => {
      await api.post("/api/waf-rules", rule);
      await refreshAll();
    },
    [refreshAll]
  );

  const toggleRule = useCallback(
    async (id) => {
      await api.patch(`/api/waf-rules/${id}`, {});
      await refreshAll();
    },
    [refreshAll]
  );

  const deleteRule = useCallback(
    async (id) => {
      await api.del(`/api/waf-rules/${id}`);
      await refreshAll();
    },
    [refreshAll]
  );

  const blockIp = useCallback(
    async (payload) => {
      await api.post("/api/blocked-ips", payload);
      await refreshAll();
    },
    [refreshAll]
  );

  const toggleBlockIp = useCallback(
    async (id) => {
      await api.patch(`/api/blocked-ips/${id}`, {});
      await refreshAll();
    },
    [refreshAll]
  );

  const deleteBlockIp = useCallback(
    async (id) => {
      await api.del(`/api/blocked-ips/${id}`);
      await refreshAll();
    },
    [refreshAll]
  );

  // ---------- TRAFFIC, INCIDENTS & ML ----------

  const recordFlow = useCallback(
    async (websiteId, features, extra = {}) => {
      const res = await api.post("/api/ml/predict", {
        websiteId,
        features,
        ...extra,
      });

      await refreshAll();

      return res;
    },
    [refreshAll]
  );

  const submitLogFeedback = useCallback(
    async (logId, correctedLabel, correctedVector) => {
      const res = await api.post(
        `/api/logs/${logId}/feedback`,
        { correctedLabel, correctedVector }
      );

      await refreshAll();

      return res;
    },
    [refreshAll]
  );

  const incidentAction = useCallback(
    async (id, action) => {
      const res = await api.post(
        `/api/incidents/${id}/action`,
        { action }
      );

      await refreshAll();

      return res;
    },
    [refreshAll]
  );

  const retrainModel = useCallback(
    async (params = {}) => {
      const res = await api.post(
        "/api/ml/train",
        params
      );

      if (res.metrics) {
        setMlMetrics(res.metrics);
      }

      await refreshAll();

      return res.metrics;
    },
    [refreshAll]
  );

  // ---------- ADMIN ----------

  const adminToggleUser = useCallback(
    async (id) => {
      await api.patch(`/api/admin/users/${id}`, {});
      await refreshAll();
    },
    [refreshAll]
  );

  const adminDeleteUser = useCallback(
    async (id) => {
      await api.del(`/api/admin/users/${id}`);
      await refreshAll();
    },
    [refreshAll]
  );

  const adminAssignWebsite = useCallback(
    async (websiteId, userId) => {
      await api.post("/api/admin/website-access", {
        websiteId,
        userId,
      });

      await refreshAll();
    },
    [refreshAll]
  );

  const resetAll = useCallback(async () => {
    await api.post("/api/admin/reset");

    const setup = await api
      .get("/api/auth/setup-status")
      .catch(() => ({ needsSetup: true }));

    setNeedsSetup(!!setup.needsSetup);

    logout();
  }, [logout]);

  // ---------- APP CONTEXT VALUE ----------

  const value = useMemo(
    () => ({
      db,
      user,
      needsSetup,
      authReady,
      backendInfo,
      mlMetrics,
      publicOverview,
      tick,
      messages,
      flash,

      refreshAll,
      setupAdmin,
      login,
      register,
      loginWithGoogle,
      logout,
      updateProfile,
      changePassword,

      addWebsite,
      updateWebsite,
      deleteWebsite,
      verifyWebsite,
      probeWebsite,
      testAlert,

      addRule,
      toggleRule,
      deleteRule,
      blockIp,
      toggleBlockIp,
      deleteBlockIp,

      recordFlow,
      submitLogFeedback,
      incidentAction,
      retrainModel,

      adminToggleUser,
      adminDeleteUser,
      adminAssignWebsite,
      resetAll,
    }),
    [
      db,
      user,
      needsSetup,
      authReady,
      backendInfo,
      mlMetrics,
      publicOverview,
      tick,
      messages,
      flash,

      refreshAll,
      setupAdmin,
      login,
      register,
      loginWithGoogle,
      logout,
      updateProfile,
      changePassword,

      addWebsite,
      updateWebsite,
      deleteWebsite,
      verifyWebsite,
      probeWebsite,
      testAlert,

      addRule,
      toggleRule,
      deleteRule,
      blockIp,
      toggleBlockIp,
      deleteBlockIp,

      recordFlow,
      submitLogFeedback,
      incidentAction,
      retrainModel,

      adminToggleUser,
      adminDeleteUser,
      adminAssignWebsite,
      resetAll,
    ]
  );

  return (
    <AppContext.Provider value={value}>
      {children}
    </AppContext.Provider>
  );
}

export const useApp = () => useContext(AppContext);
