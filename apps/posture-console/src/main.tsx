import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { createConsoleContainer } from "./infrastructure/container";
import { App } from "./presentation/App";
import "./presentation/styles.css";

const container = createConsoleContainer();
const rootEl = document.getElementById("root");
if (rootEl) {
  createRoot(rootEl).render(
    <StrictMode>
      <App container={container} />
    </StrictMode>,
  );
}
