import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import "./styles.css";
import App from "./App";
import { MiniMonitor } from "./components/MiniMonitor";

const isMini =
  typeof window !== "undefined" &&
  new URLSearchParams(window.location.search).get("view") === "mini";

createRoot(document.getElementById("root")!).render(
  <StrictMode>{isMini ? <MiniMonitor /> : <App />}</StrictMode>
);
