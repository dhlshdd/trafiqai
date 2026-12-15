import React from "react";
import ReactDOM from "react-dom/client";
import { BrowserRouter } from "react-router-dom";
import App from "./App";
import { AppProvider } from "./store/AppContext";
import "./styles/style.css";
import "./styles/cloudflare-theme.css";
import "./styles/public.css";
import "./styles/react-extra.css";
import "./styles/blue-cloud-redesign.css";
import "./styles/blue-cloud-refined.css";
import "./styles/mobile-refinement.css";
import "./styles/premium-visual-theme.css";

ReactDOM.createRoot(document.getElementById("root")).render(
  <React.StrictMode>
    <BrowserRouter>
      <AppProvider>
        <App />
      </AppProvider>
    </BrowserRouter>
  </React.StrictMode>
);

import "./styles/forced-dark.css";
