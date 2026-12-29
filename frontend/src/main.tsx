import { StrictMode } from "react";
// The file with the width axis, so headlines and labels can be set narrower.
import "@fontsource-variable/ibm-plex-sans/wdth.css";
import "@fontsource-variable/jetbrains-mono";
import { createRoot } from "react-dom/client";
import { BrowserRouter } from "react-router";
import { AppRoutes } from "./App";
import "./index.css";

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <BrowserRouter>
      <AppRoutes />
    </BrowserRouter>
  </StrictMode>,
);
