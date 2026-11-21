/// <reference types="vite/client" />

interface ImportMetaEnv {
  readonly VITE_CORRELATOR_API_BASE?: string;
  readonly VITE_AGENT_API_BASE?: string;
  readonly VITE_GUARD_API_BASE?: string;
}

interface ImportMeta {
  readonly env: ImportMetaEnv;
}
