import {
  READ_PAGE,
  READ_CHUNK_PAGES,
  previewChunkInfo,
  previewErrorText,
  previewFileName,
  previewLineCount,
  renderCodeHtml,
  createPreviewSession
} from '/preview-core.mjs';
import {
  workspacePath,
  workspaceLabel,
  workspaceOptionText,
  resolveWorkspaceSelection
} from '/workspace-core.mjs';
import { createI18n, negotiateLocale, matchLocaleTag, SUPPORTED_LOCALES } from '/i18n.mjs';
import zhCN from '/locales/zh-CN.mjs';
import enUS from '/locales/en-US.mjs';
import ruRU from '/locales/ru-RU.mjs';
import kkKZ from '/locales/kk-KZ.mjs';
import { toolTitle, toolDescription } from '/tool-i18n.mjs';
import {
  applyDeviceOsCache,
  deviceOsKind,
  deviceOsLabel,
  deviceOsIconKey,
  deviceOsTitle,
  deviceOsSub,
  deviceIconClass,
  deviceOsIconClass
} from '/os-icons.mjs';

const app = document.getElementById('app');
const toastStack = document.getElementById('toasts');

const ICON = {
  grid: '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="7" height="7" rx="2"/><rect x="14" y="3" width="7" height="7" rx="2"/><rect x="3" y="14" width="7" height="7" rx="2"/><rect x="14" y="14" width="7" height="7" rx="2"/></svg>',
  monitor: '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="2.5" y="4" width="19" height="13" rx="2.5"/><path d="M8 21h8M12 17v4"/></svg>',
  osMac: '<svg width="18" height="18" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path d="M16.37 12.6c0-2.4 1.96-3.56 2.05-3.62-1.12-1.64-2.86-1.86-3.48-1.89-1.48-.15-2.89.87-3.64.87-.75 0-1.91-.85-3.14-.83-1.61.02-3.1.94-3.93 2.38-1.68 2.91-.43 7.2 1.2 9.56.8 1.15 1.75 2.44 3 2.39 1.2-.05 1.66-.78 3.12-.78s1.87.78 3.14.75c1.3-.02 2.12-1.18 2.91-2.34.92-1.34 1.3-2.64 1.32-2.71-.03-.01-2.53-.97-2.55-3.86zM14.1 5.4c.66-.8 1.1-1.9.98-3-.95.04-2.1.63-2.78 1.43-.61.7-1.14 1.82-1 2.89 1.06.08 2.14-.54 2.8-1.32z"/></svg>',
  osWindows: '<svg width="18" height="18" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path d="M3 5.4 10.4 4.4v7.3H3V5.4Zm8.6-1.2L21 3v8.7h-9.4V4.2ZM3 12.8h7.4v7.3L3 19.1v-6.3Zm8.6 0H21V21l-9.4-1.3v-6.9Z"/></svg>',
  osLinux: '<svg width="18" height="18" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path fill-rule="evenodd" clip-rule="evenodd" d="M12 2.1c-2.2 0-3.7 1.9-3.7 4.6 0 1.3.4 2.5.9 3.4-1 .9-1.8 2.4-2.1 4.1-.3 1.7-1 2.6-1.8 3.5-.7.8-.7 1.8-.1 2.3.5.4 1.4.4 2.3.1.9 1 2.7 1.6 4.5 1.6s3.6-.6 4.5-1.6c.9.3 1.8.3 2.3-.1.6-.5.6-1.5-.1-2.3-.8-.9-1.5-1.8-1.8-3.5-.3-1.7-1.1-3.2-2.1-4.1.5-.9.9-2.1.9-3.4 0-2.7-1.5-4.6-3.7-4.6ZM10.8 5.3a.85.85 0 1 0 0 1.7.85.85 0 0 0 0-1.7Zm2.4 0a.85.85 0 1 0 0 1.7.85.85 0 0 0 0-1.7ZM12 7.1c.6 0 1.3.6 1.3 1.2 0 .4-.6.6-1.3.6s-1.3-.2-1.3-.6c0-.6.7-1.2 1.3-1.2Z"/><ellipse cx="7.4" cy="20.4" rx="2.8" ry="1.2"/><ellipse cx="16.6" cy="20.4" rx="2.8" ry="1.2"/></svg>',
  osUbuntu: '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" aria-hidden="true"><circle cx="12" cy="12" r="8.9" opacity=".28"/><circle cx="12" cy="4.4" r="2" fill="currentColor" stroke="none"/><circle cx="5.1" cy="16.2" r="2" fill="currentColor" stroke="none"/><circle cx="18.9" cy="16.2" r="2" fill="currentColor" stroke="none"/><path d="M10.3 5.2c-3.1 1-5.4 3.5-6.2 6.6M18.6 10.2c.7 1.1 1.1 2.4 1.1 3.8M5.8 17.8c1.7 2.4 4.4 3.8 7.4 3.8"/></svg>',
  osDebian: '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><path d="M18.8 4.6C16.6 2.8 13.5 2 10.7 2.8 6.6 3.9 3.6 7.8 4.2 11.9c.5 3.4 3.7 5.7 7 5.4 2.4-.2 4.3-2 4.5-4.3.2-2-1.2-3.7-3.1-3.9-1.7-.2-3.2.9-3.5 2.5-.2 1.3.6 2.5 1.9 2.8 1 .2 2-.4 2.3-1.4"/><path d="M18.8 4.6c1.2 1.2 1.9 2.8 2.1 4.5"/></svg>',
  osFedora: '<svg width="18" height="18" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path d="M15.4 2.8c-3.8 0-6.5 2.4-6.5 6.2v1.8H6.2v3.4h2.7v7h3.6v-7h3.2v-3.4h-3.2V9.3c0-1.2.7-1.9 1.9-1.9h1.6V3.1c-.3-.2-.6-.3-.6-.3Z"/></svg>',
  osArch: '<svg width="18" height="18" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path fill-rule="evenodd" d="M12 2 21.6 22h-5.4l-1.4-3.2H9.2L7.8 22H2.4L12 2Zm0 7.1-1.7 5.7h3.4L12 9.1Z"/></svg>',
  osAlpine: '<svg width="18" height="18" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path fill-rule="evenodd" d="M2.4 20 9.3 6.8l3.1 5.8 2.6-4.5L21.6 20H2.4Zm6.2-3.4h2.9l-1.4-2.7-1.5 2.7Z"/></svg>',
  osCentos: '<svg width="18" height="18" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path fill-rule="evenodd" d="M12 2.4 14.6 8l6.3-1-3.3 5.5 3.3 5.5-6.3-1L12 21.6 9.4 16l-6.3 1 3.3-5.5L3.1 6l6.3 1L12 2.4Zm0 5.2L10.7 11h2.6L12 7.6Z"/></svg>',
  osRedhat: '<svg width="18" height="18" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path d="M2.8 16.4c0 2.6 2.4 4.6 5.6 4.6h7.2c3.2 0 5.6-2 5.6-4.6v-2.9c0-.9-.7-1.6-1.6-1.6-.6 0-1.1.3-1.4.7-.5-.8-1.4-1.3-2.4-1.3-.9 0-1.7.4-2.2 1-.4-.4-1-.7-1.7-.7-1.3 0-2.4 1.1-2.4 2.4 0 .2 0 .4.1.6H2.8v1.8Z"/><path d="M7.2 9.8c.8-1.8 2.6-3 4.8-3s4 1.2 4.8 3c.3-.1.6-.2.9-.2 1.6 0 2.9 1.1 3.4 2.6-.4-2.2-2.3-3.8-4.6-3.8-.4 0-.8 0-1.2.1-.8-1.4-2.3-2.4-4.1-2.4s-3.3 1-4.1 2.4c-.4-.1-.8-.1-1.2-.1-2.3 0-4.2 1.6-4.6 3.8.5-1.5 1.8-2.6 3.4-2.6.3 0 .6.1.9.2Z" opacity=".65"/></svg>',
  osRocky: '<svg width="18" height="18" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path fill-rule="evenodd" d="M2 20 8.6 7.2l3.4 6.1 2.5-4.4L22 20H2Zm8.1-4.1h2.3l-1.1-2-1.2 2Z"/></svg>',
  osAlma: '<svg width="18" height="18" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path fill-rule="evenodd" d="M12 2.2 21.8 20.8H2.2L12 2.2Zm0 6.4-4.6 8.5h9.2L12 8.6Z"/></svg>',
  osMint: '<svg width="18" height="18" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path fill-rule="evenodd" d="M12 2.2C6.9 2.2 2.8 6.1 2.8 10.9c0 5 4 9.4 9.2 11.3 5.2-1.9 9.2-6.3 9.2-11.3 0-4.8-4.1-8.7-9.2-8.7Zm0 4.1c2.8 0 5 2.1 5 4.7 0 2.4-2 4.5-5 5.6-3-1.1-5-3.2-5-5.6 0-2.6 2.2-4.7 5-4.7Z"/></svg>',
  osManjaro: '<svg width="18" height="18" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path d="M3.4 4.5h4.2v15H3.4zM9.9 7.8h4.2v11.7H9.9zM16.4 11.1h4.2v8.4h-4.2z"/></svg>',
  osGentoo: '<svg width="18" height="18" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path fill-rule="evenodd" d="M12 2.2a9.8 9.8 0 1 0 0 19.6 9.8 9.8 0 0 0 0-19.6Zm0 3.2a6.6 6.6 0 1 1 0 13.2 6.6 6.6 0 0 1 0-13.2Zm-1.4 3.3h4.2v2.1h-2.5v3.2h3.1v2.1H8.2V8.7h2.4Z"/></svg>',
  osNixos: '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 2.2v19.6M3.4 7.1l17.2 9.8M20.6 7.1 3.4 16.9"/><path d="M9.5 3.4 12 6l2.5-2.6M9.5 20.6 12 18l2.5 2.6M4.1 10.2l3.5-.9-.9-3.5M19.9 13.8l-3.5.9.9 3.5M19.9 10.2l-3.5-.9.9-3.5M4.1 13.8l3.5.9-.9 3.5" stroke-width="1.4"/></svg>',
  osKali: '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4 20V4l8.5 8L4 20Z"/><path d="M12.5 12H21M16 7.5l4 4.5-4 4.5"/></svg>',
  osPop: '<svg width="18" height="18" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path fill-rule="evenodd" d="M12 2.2a9.8 9.8 0 1 0 0 19.6 9.8 9.8 0 0 0 0-19.6Zm0 3.2a6.6 6.6 0 1 1 0 13.2 6.6 6.6 0 0 1 0-13.2Zm0 2.7a3.9 3.9 0 1 0 0 7.8 3.9 3.9 0 0 0 0-7.8Z"/></svg>',
  osElementary: '<svg width="18" height="18" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path fill-rule="evenodd" d="M12 2.2a9.8 9.8 0 1 0 0 19.6 9.8 9.8 0 0 0 0-19.6Zm0 3.2a6.6 6.6 0 1 0 0 13.2 6.6 6.6 0 0 0 0-13.2Zm-3.2 4.9h6.4v2.2h-4.2v1.2h3.6V15H9.2v-4.7h-.4Z"/></svg>',
  folder: '<svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M3 7a2 2 0 0 1 2-2h4l2 2.5h8a2 2 0 0 1 2 2V18a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2Z"/></svg>',
  file: '<svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8Z"/><path d="M14 3v5h5"/></svg>',
  tool: '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M14.7 6.3a4.5 4.5 0 0 0-5.9 5.9L3.4 17.6a2 2 0 1 0 2.8 2.8l5.4-5.4a4.5 4.5 0 0 0 5.9-5.9l-2.8 2.8-2.2-.6-.6-2.2Z"/></svg>',
  terminal: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="m5 7 5 5-5 5M12 19h7"/></svg>',
  user: '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="8" r="4"/><path d="M4 20c0-3.3 3.6-6 8-6s8 2.7 8 6"/></svg>',
  refresh: '<svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M20 11a8 8 0 0 0-14.9-3M4 4v4h4"/><path d="M4 13a8 8 0 0 0 14.9 3M20 20v-4h-4"/></svg>',
  copy: '<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>',
  check: '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="m5 12 4.5 4.5L19 7"/></svg>',
  chevronRight: '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="m9 6 6 6-6 6"/></svg>',
  chevronLeft: '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="m15 6-6 6 6 6"/></svg>',
  arrowRight: '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M5 12h14M13 6l6 6-6 6"/></svg>',
  search: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/></svg>',
  logout: '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/><path d="m16 17 5-5-5-5M21 12H9"/></svg>',
  shield: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3 4.5 6v5.5c0 4.6 3.2 7.6 7.5 9.5 4.3-1.9 7.5-4.9 7.5-9.5V6Z"/><path d="m9 12 2 2 4-4"/></svg>',
  link: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M10 13a5 5 0 0 0 7.1 0l2.4-2.4a5 5 0 0 0-7.1-7.1L11 4.9"/><path d="M14 11a5 5 0 0 0-7.1 0l-2.4 2.4a5 5 0 0 0 7.1 7.1L13 19.1"/></svg>',
  x: '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><path d="M6 6l12 12M18 6 6 18"/></svg>',
  alert: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M12 9v4M12 17h.01"/><path d="M10.3 3.9 2.6 17.4A2 2 0 0 0 4.3 20h15.4a2 2 0 0 0 1.7-2.6L13.7 3.9a2 2 0 0 0-3.4 0Z"/></svg>',
  sparkles: '<svg width="26" height="26" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3l1.8 5.2L19 10l-5.2 1.8L12 17l-1.8-5.2L5 10l5.2-1.8Z"/><path d="M19 15l.8 2.2L22 18l-2.2.8L19 21l-.8-2.2L16 18l2.2-.8Z"/></svg>',
  cpu: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="6" y="6" width="12" height="12" rx="2"/><path d="M9 2v4M15 2v4M9 18v4M15 18v4M2 9h4M2 15h4M18 9h4M18 15h4"/></svg>',
  layers: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="m12 3 9 5-9 5-9-5Z"/><path d="m3 13 9 5 9-5"/></svg>',
  wifi: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M5 12.5a10 10 0 0 1 14 0M8.5 16a5 5 0 0 1 7 0"/><circle cx="12" cy="19.5" r="1"/></svg>',
  clock: '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/></svg>',
  lock: '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="4" y="10" width="16" height="11" rx="2.5"/><path d="M8 10V7a4 4 0 0 1 8 0v3"/></svg>',
  info: '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><path d="M12 11v5M12 8h.01"/></svg>',
  wrap: '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M4 6h16M4 12h13a3 3 0 0 1 0 6h-4"/><path d="m15 16-2 2 2 2M4 18h5"/></svg>',
  expand: '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M8 3H5a2 2 0 0 0-2 2v3M16 3h3a2 2 0 0 1 2 2v3M8 21H5a2 2 0 0 1-2-2v-3M16 21h3a2 2 0 0 0 2-2v-3"/></svg>',
  collapse: '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M8 3v3a2 2 0 0 1-2 2H3M16 3v3a2 2 0 0 0 2 2h3M8 21v-3a2 2 0 0 0-2-2H3M16 21v-3a2 2 0 0 1 2-2h3"/></svg>'
,
  chevronDown: '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="m6 9 6 6 6-6"/></svg>',
  globe: '<svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3a14.5 14.5 0 0 1 0 18M12 3a14.5 14.5 0 0 0 0 18"/></svg>',
  history: '<svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M3 12a9 9 0 1 0 3-6.7L3 8"/><path d="M3 3v5h5M12 7v5l3.5 2"/></svg>'
};

function initialLocale() {
  try {
    const q = new URLSearchParams(location.search).get('lang');
    const fromParam = q ? matchLocaleTag(q) : '';
    if (fromParam) return fromParam;
  } catch (e) {}
  try {
    const saved = window.localStorage.getItem('meadeo_locale');
    const fromSaved = saved ? matchLocaleTag(saved) : '';
    if (fromSaved) return fromSaved;
  } catch (e) {}
  const meta = document.querySelector('meta[name="meadeo-locale"]');
  const fromMeta = meta ? meta.getAttribute('content') : '';
  if (fromMeta && fromMeta.indexOf('__') === -1) {
    const hit = matchLocaleTag(fromMeta);
    if (hit) return hit;
  }
  if (typeof navigator !== 'undefined' && navigator.language) return negotiateLocale(navigator.language);
  return 'zh-CN';
}

const i18n = createI18n({
  messages: { 'zh-CN': zhCN, 'en-US': enUS, 'ru-RU': ruRU, 'kk-KZ': kkKZ },
  locale: initialLocale()
});

const LOCALE_OPTIONS = [
  { code: 'zh-CN', name: '简体中文' },
  { code: 'en-US', name: 'English' },
  { code: 'ru-RU', name: 'Русский' },
  { code: 'kk-KZ', name: 'Қазақша' }
];

function localeName(code) {
  const hit = LOCALE_OPTIONS.find(function (item) { return item.code === code; });
  return hit ? hit.name : code;
}

function t(key, params) { return i18n.t(key, params); }
function currentLocale() { return i18n.getLocale(); }
function wsLabelText(w) { return workspaceLabel(w, t('common.workspaceFallback')); }

const VIEW_EYEBROWS = {
  overview: 'OVERVIEW', devices: 'DEVICES', workspaces: 'WORKSPACES',
  files: 'FILES', tools: 'TOOLS', calls: 'ACTIVITY', account: 'ACCOUNT'
};

function viewMeta(view) {
  const key = Object.prototype.hasOwnProperty.call(VIEW_EYEBROWS, view) ? view : 'overview';
  return { eyebrow: VIEW_EYEBROWS[key], title: t('view.' + key + '.title'), sub: t('view.' + key + '.sub') };
}

function closeLangMenusExcept(keep) {
  ['lang-menu', 'login-lang-menu'].forEach(function (id) {
    const menu = document.getElementById(id);
    if (!menu || menu === keep) return;
    menu.hidden = true;
  });
  ['lang-btn', 'login-lang-btn'].forEach(function (id) {
    const btn = document.getElementById(id);
    if (btn && (!keep || btn.getAttribute('data-lang-menu-toggle') !== keep.id)) btn.setAttribute('aria-expanded', 'false');
  });
}

function closeLangMenu() {
  closeLangMenusExcept(null);
}

function renderLangMenuIn(menu) {
  if (!menu) return;
  const cur = currentLocale();
  menu.innerHTML = LOCALE_OPTIONS.map(function (item) {
    const active = cur === item.code;
    return '<button type="button" role="menuitemradio" aria-checked="' + (active ? 'true' : 'false') + '" class="lang-option' + (active ? ' active' : '') + '" data-lang="' + item.code + '">' +
      '<span>' + item.name + '</span><span class="lang-check">' + (active ? ICON.check : '') + '</span></button>';
  }).join('');
}

function renderLangMenu() {
  renderLangMenuIn(document.getElementById('lang-menu'));
  renderLangMenuIn(document.getElementById('login-lang-menu'));
}

function refreshShellTexts() {
  const nav = document.getElementById('nav');
  if (nav) nav.setAttribute('aria-label', t('nav.label'));
  app.querySelectorAll('.nav-item').forEach(function (b) {
    const v = b.getAttribute('data-view');
    const span = b.querySelector('span');
    if (span) span.textContent = t('nav.' + v);
  });
  const chip = app.querySelector('.account-chip');
  if (chip) chip.setAttribute('title', t('nav.account'));
  const conn = app.querySelector('.conn-pill');
  if (conn) {
    conn.title = t('common.connectedTitle');
    const txt = conn.querySelector('span:not(.dot)');
    if (txt) txt.textContent = t('common.connected');
  }
  const rb = document.getElementById('refresh-btn');
  if (rb) { rb.title = t('shell.refreshData'); rb.setAttribute('aria-label', t('shell.refreshData')); }
  const lb = document.getElementById('lang-btn');
  if (lb) { lb.title = t('lang.label'); lb.setAttribute('aria-label', t('lang.label')); }
  const meta = viewMeta(state.view);
  document.title = meta.title + ' · Meadeo Remote';
  const te = document.getElementById('page-eyebrow');
  const tt = document.getElementById('page-title');
  const ts = document.getElementById('page-sub');
  if (te) te.textContent = meta.eyebrow;
  if (tt) tt.textContent = meta.title;
  if (ts) ts.textContent = meta.sub;
  renderLangMenu();
  renderFrontendVersionUI();
}

function applyLocale(next, options) {
  const opts = options || {};
  const locale = i18n.setLocale(next);
  document.documentElement.lang = locale;
  if (opts.persist !== false) {
    try { window.localStorage.setItem('meadeo_locale', locale); } catch (e) {}
    if (opts.remote !== false) {
      fetch('/api/locale', {
        method: 'POST', credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ locale: locale })
      }).catch(function () {});
    }
  }
  closeLangMenu();
  if (!state.session || !state.session.authenticated) {
    renderLogin();
  } else {
    refreshShellTexts();
    renderCurrentView(true);
    const vmodal = document.querySelector('#modal-backdrop .version-modal');
    if (vmodal) renderVersionModalContent(vmodal);
  }
}

function readStoredWorkspaceId() {
  try { return window.localStorage.getItem('meadeo_selected_workspace') || null; } catch (e) { return null; }
}

function storeWorkspaceId(id) {
  try {
    if (id) window.localStorage.setItem('meadeo_selected_workspace', id);
    else window.localStorage.removeItem('meadeo_selected_workspace');
  } catch (e) {}
}

const state = {
  session: null,
  view: 'overview',
  loading: { devices: true, workspaces: true, tools: true },
  errors: {},
  devices: [],
  workspaces: [],
  selectedWorkspaceId: readStoredWorkspaceId(),
  tools: [],
  toolQuery: '',
  files: { path: '.', entries: [], loading: false, error: null, preview: null, loaded: false, ui: { wrap: true, expanded: false } },
  calls: { loaded: false, loading: false, error: null, items: [], hasMore: false, nextCursor: null, selectedId: null, detail: null, detailLoading: false, detailError: null }
};

function currentWorkspace() {
  const resolved = resolveWorkspaceSelection(state.workspaces, state.selectedWorkspaceId);
  if (state.selectedWorkspaceId !== resolved.selectedId) {
    state.selectedWorkspaceId = resolved.selectedId;
    storeWorkspaceId(resolved.selectedId);
  }
  return resolved.workspace;
}

function resetFilesForWorkspace() {
  previewSession.invalidate();
  const f = state.files;
  f.path = '.';
  f.entries = [];
  f.loading = false;
  f.error = null;
  f.preview = null;
  f.loaded = false;
  f.ui.expanded = false;
}

function syncWorkspaceSelection() {
  const resolved = resolveWorkspaceSelection(state.workspaces, state.selectedWorkspaceId);
  if (state.selectedWorkspaceId !== resolved.selectedId) {
    state.selectedWorkspaceId = resolved.selectedId;
    storeWorkspaceId(resolved.selectedId);
    resetFilesForWorkspace();
  }
  return resolved.workspace;
}

function openWorkspaceFiles(workspaceId, resetToRoot) {
  const ws = (state.workspaces || []).find(function (w) { return w && w.workspaceId === workspaceId; });
  if (!ws) return;
  const changed = state.selectedWorkspaceId !== workspaceId;
  if (changed || resetToRoot) {
    state.selectedWorkspaceId = workspaceId;
    storeWorkspaceId(workspaceId);
    resetFilesForWorkspace();
  }
  if (state.view === 'files') {
    if (!state.files.loaded) openDir('.');
    else renderCurrentView();
  } else {
    switchView('files');
  }
}

function esc(v) {
  return String(v == null ? '' : v).replace(/[&<>"']/g, function (c) {
    return ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c];
  });
}

function initials(name) {
  const s = String(name || 'M').trim();
  if (!s) return 'M';
  const parts = s.split(/\s+/);
  if (parts.length >= 2 && /^[A-Za-z]/.test(s)) return (parts[0][0] + parts[parts.length - 1][0]).toUpperCase();
  return s.slice(0, 1).toUpperCase();
}

function avatarHtml(acc, cls) {
  const display = (acc && (acc.displayName || acc.username)) || 'Member';
  const url = acc && acc.avatar;
  if (url) return '<span class="' + cls + '"><img src="' + esc(url) + '" alt="" referrerpolicy="no-referrer"></span>';
  return '<span class="' + cls + '">' + esc(initials(display)) + '</span>';
}

function toDate(value) {
  if (value === null || value === undefined || value === '') return null;
  if (typeof value === 'number') return new Date(value < 1e12 ? value * 1000 : value);
  const s = String(value).trim();
  if (/^\d+$/.test(s)) {
    const n = Number(s);
    return new Date(n < 1e12 ? n * 1000 : n);
  }
  const d = new Date(value);
  return Number.isNaN(d.getTime()) ? null : d;
}

function formatRelative(value) {
  const d = toDate(value);
  if (!d) return '—';
  const diff = Date.now() - d.getTime();
  const abs = Math.abs(diff);
  if (abs < 45000) return t('common.justNow');
  const mins = Math.round(abs / 60000);
  if (mins < 60) return t(diff >= 0 ? 'common.minutesAgo' : 'common.minutesLater', { count: mins });
  const hours = Math.round(mins / 60);
  if (hours < 24) return t(diff >= 0 ? 'common.hoursAgo' : 'common.hoursLater', { count: hours });
  const days = Math.round(hours / 24);
  if (days < 30) return t(diff >= 0 ? 'common.daysAgo' : 'common.daysLater', { count: days });
  return i18n.formatDate(d, { year: 'numeric', month: 'short', day: 'numeric' });
}

function formatDate(value) {
  const d = toDate(value);
  if (!d) return '—';
  return i18n.formatDate(d, { year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', hour12: false });
}

function shortId(id) {
  const s = String(id || '');
  if (!s) return '—';
  return s.length > 14 ? s.slice(0, 8) + '…' + s.slice(-4) : s;
}

function formatBytes(n) {
  const v = Number(n);
  if (!Number.isFinite(v)) return '—';
  if (v < 1024) return v + ' B';
  if (v < 1024 * 1024) return (v / 1024).toFixed(1) + ' KB';
  return (v / 1024 / 1024).toFixed(1) + ' MB';
}

function toast(message, type) {
  type = type || 'info';
  const el = document.createElement('div');
  el.className = 'toast toast-' + type;
  const ic = type === 'success' ? ICON.check : type === 'error' ? ICON.alert : ICON.info;
  el.innerHTML = ic + '<span>' + esc(message) + '</span>';
  toastStack.appendChild(el);
  setTimeout(function () {
    el.classList.add('leaving');
    setTimeout(function () { el.remove(); }, 300);
  }, 3200);
}

async function copyText(text, btn) {
  try {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(text);
    } else {
      const ta = document.createElement('textarea');
      ta.value = text;
      ta.style.position = 'fixed';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.select();
      document.execCommand('copy');
      ta.remove();
    }
    if (btn) {
      const original = btn.dataset.copyOriginal || btn.innerHTML;
      btn.dataset.copyOriginal = original;
      const hadLabel = btn.hasAttribute('data-label');
      clearTimeout(Number(btn.dataset.copyTimer) || 0);
      btn.classList.add('copied');
      btn.innerHTML = ICON.check + (hadLabel ? '<span>' + esc(t('common.copied')) + '</span>' : '');
      btn.dataset.copyTimer = String(setTimeout(function () {
        btn.classList.remove('copied');
        btn.innerHTML = original;
        delete btn.dataset.copyOriginal;
        delete btn.dataset.copyTimer;
      }, 1500));
    }
  } catch (e) {
    toast(t('common.copyFailed'), 'error');
  }
}

async function apiMcp(method, params) {
  const res = await fetch('/api/mcp', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ method: method, params: params || {} })
  });
  let data = null;
  try { data = await res.json(); } catch (e) { data = null; }
  if (!res.ok || !data || !data.ok) {
    if (res.status === 401) {
      state.session = { authenticated: false };
      renderLogin();
      toast(t('common.sessionExpired'), 'error');
    }
    const err = new Error((data && (data.message || data.error)) || t('common.requestFailed'));
    err.code = data && data.error;
    throw err;
  }
  return data.result;
}

function unwrapTool(result) {
  if (!result) return null;
  if (result.structuredContent) return result.structuredContent;
  const first = result.content && result.content[0];
  if (first && typeof first.text === 'string') {
    try { return JSON.parse(first.text); } catch (e) { return { text: first.text }; }
  }
  return result;
}

const WORKSPACE_TOOLS = new Set(['list_directory', 'get_file_info', 'read_file', 'read_multiple_files', 'create_directory', 'write_file', 'move_file', 'edit_block', 'start_search', 'list_searches', 'get_more_search_results', 'stop_search', 'start_process', 'read_process_output', 'interact_with_process', 'list_sessions', 'list_processes', 'kill_process']);

async function ensureTarget() {
  let ws = currentWorkspace();
  if (ws) return ws;
  try {
    const d = await callTool('list_workspaces', {});
    if (d && Array.isArray(d.workspaces) && d.workspaces.length) {
      state.workspaces = d.workspaces;
      ws = currentWorkspace();
      if (ws) return ws;
    }
  } catch (e) {}
  return null;
}

async function callTool(name, args) {
  let finalArgs = args || {};
  if (WORKSPACE_TOOLS.has(name) && (!finalArgs.deviceId || !finalArgs.workspaceId)) {
    const ws = await ensureTarget();
    finalArgs = Object.assign({}, finalArgs);
    if (ws) {
      if (!finalArgs.deviceId) finalArgs.deviceId = ws.deviceId;
      if (!finalArgs.workspaceId) finalArgs.workspaceId = ws.workspaceId;
    }
    if (!finalArgs.deviceId && state.devices && state.devices[0]) finalArgs.deviceId = state.devices[0].deviceId;
  }
  const result = await apiMcp('tools/call', { name: name, arguments: finalArgs });
  const data = unwrapTool(result);
  if (result && result.isError) {
    const err = new Error((data && (data.code || data.message)) || t('common.toolFailed'));
    err.code = data && data.code;
    throw err;
  }
  if (data && typeof data === 'object' && data.code) {
    const err = new Error(data.code);
    err.code = data.code;
    err.data = data;
    throw err;
  }
  return data;
}

function loadedChannel() {
  const el = document.querySelector('meta[name="meadeo-channel"]');
  const val = el ? el.getAttribute('content') : '';
  return val === 'canary' ? 'canary' : 'stable';
}

function readMetaFrontend() {
  const el = document.querySelector('meta[name="meadeo-frontend"]');
  return normalizeFrontend(el ? el.getAttribute('content') : '');
}

function releaseNoteText(n) {
  const loc = currentLocale();
  if (loc === 'ru-RU') return n.ru || n.en || n.text;
  if (loc === 'kk-KZ') return n.kk || n.en || n.text;
  if (loc === 'en-US') return n.en || n.text;
  return n.text;
}

function normalizeReleaseEntry(r) {
  if (!r || typeof r !== 'object' || !r.version) return null;
  const notes = Array.isArray(r.notes) ? r.notes.filter(function (n) { return n && typeof n.text === 'string' && n.text; }).map(function (n) {
    return {
      type: n.type === 'feat' || n.type === 'fix' ? n.type : 'improve',
      text: String(n.text),
      en: typeof n.en === 'string' ? n.en : '',
      ru: typeof n.ru === 'string' ? n.ru : '',
      kk: typeof n.kk === 'string' ? n.kk : ''
    };
  }) : [];
  return { version: String(r.version), date: typeof r.date === 'string' ? r.date : '', notes };
}

function normalizeFrontend(raw) {
  if (!raw) return null;
  if (typeof raw === 'string') {
    const full = raw.trim();
    if (!full || full.indexOf('__') !== -1) return null;
    const plus = full.indexOf('+');
    const version = plus >= 0 ? full.slice(0, plus) : full;
    const build = plus >= 0 ? full.slice(plus + 1) : '';
    return { version, build, full, label: 'v' + version, releasedAt: '', date: '', releases: [], channel: loadedChannel() };
  }
  if (typeof raw !== 'object') return null;
  const full = typeof raw.full === 'string' ? raw.full.trim() : '';
  const version = typeof raw.version === 'string' ? raw.version.trim() : (full ? full.split('+')[0] : '');
  const build = typeof raw.build === 'string' ? raw.build.trim() : '';
  const id = full || (version && build ? version + '+' + build : '');
  if (!id || id.indexOf('__') !== -1 || !version) return null;
  const releases = Array.isArray(raw.releases) ? raw.releases.map(normalizeReleaseEntry).filter(Boolean) : [];
  return {
    version, build, full: id,
    label: raw.label || ('v' + version),
    releasedAt: raw.releasedAt || '',
    date: raw.date || '',
    releases,
    channel: raw.channel === 'canary' ? 'canary' : (raw.channel === 'stable' ? 'stable' : loadedChannel()),
  };
}

const frontendState = {
  current: readMetaFrontend(),
  activeChannel: loadedChannel(),
  latest: null,
  canaryMeta: null,
  lastCheckAt: 0,
  dismissedFor: '',
  reloading: false,
  checkingManual: false,
};

function runningFrontend() {
  if (frontendState.current) return frontendState.current;
  const fromSession = state.session && state.session.frontend ? normalizeFrontend(state.session.frontend) : null;
  return fromSession || null;
}

function frontendHasUpdate() {
  const cur = runningFrontend();
  const latest = frontendState.latest;
  return !!(cur && latest && cur.full && latest.full && cur.full !== latest.full);
}

function applyFrontendInfo(raw) {
  const info = normalizeFrontend(raw && raw.frontend ? raw.frontend : raw);
  if (!info) return;
  frontendState.activeChannel = info.channel;
  if (!frontendState.current) frontendState.current = info;
  frontendState.latest = info;
  renderFrontendVersionUI();
}

function applyCanaryStatus(meta) {
  if (!meta || typeof meta !== 'object') return;
  frontendState.canaryMeta = meta;
  renderFrontendVersionUI();
}

function renderFrontendVersionUI() {
  const cur = runningFrontend();
  const latest = frontendState.latest;
  const hasUpdate = frontendHasUpdate();
  const label = cur ? cur.label : '—';
  document.querySelectorAll('.js-frontend-version').forEach(function (el) { el.textContent = label; });
  document.querySelectorAll('.js-frontend-build').forEach(function (el) { el.textContent = cur && cur.build ? cur.build : ''; });
  document.querySelectorAll('[data-version-copy]').forEach(function (el) { el.setAttribute('data-copy', cur ? cur.full : ''); });

  const ch = (cur && cur.channel) || loadedChannel();
  const canaryBadge = document.getElementById('sidebar-canary-badge');
  if (canaryBadge) {
    canaryBadge.hidden = ch !== 'canary';
    canaryBadge.textContent = t('version.canaryBadge');
  }
  const accChannelBadge = document.getElementById('account-channel-badge');
  if (accChannelBadge) {
    accChannelBadge.hidden = ch !== 'canary';
    accChannelBadge.textContent = t('version.channel.canary');
  }
  const sideBtn = document.getElementById('sidebar-version');
  if (sideBtn) {
    const sideBuild = sideBtn.querySelector('.version-chip-build');
    if (sideBuild) sideBuild.hidden = ch === 'canary';
    sideBtn.classList.toggle('has-update', hasUpdate);
    const chName = ch === 'canary' ? t('version.channel.canary') : t('version.channel.stable');
    sideBtn.title = hasUpdate
      ? t('version.chipTipUpdate', { channel: chName, version: latest.label })
      : (t('version.chipTipLatestPrefix', { channel: chName }) + ' ' + label + (cur && cur.build ? ' (' + cur.build + ')' : '') + ' · ' + t('version.viewDetailsTitle'));
  }
  const sideState = document.getElementById('sidebar-version-state');
  if (sideState) {
    sideState.textContent = hasUpdate ? t('common.canUpdate') : t('common.latest');
    sideState.classList.toggle('is-update', hasUpdate);
  }
  const accState = document.getElementById('account-version-state');
  if (accState) {
    accState.textContent = hasUpdate ? t('version.newVersionBadge', { version: latest.label }) : t('version.upToDate');
    accState.className = hasUpdate ? 'badge badge-accent' : 'badge badge-green';
  }
  const accBtn = document.getElementById('check-version-btn');
  if (accBtn && !frontendState.checkingManual) {
    const labelSpan = accBtn.querySelector('span');
    const text = hasUpdate ? t('version.updateNow') : t('version.checkUpdate');
    if (labelSpan) labelSpan.textContent = text; else accBtn.textContent = text;
    accBtn.classList.toggle('is-update', hasUpdate);
  }

  if (hasUpdate) {
    let autoDone = false;
    try { autoDone = sessionStorage.getItem('meadeo_frontend_reloaded') === latest.full; } catch (e) {}
    if (!autoDone && !frontendState.reloading && document.visibilityState === 'hidden') {
      reloadForFrontend(latest);
      return;
    }
    if (frontendState.dismissedFor !== latest.full) showUpdateBanner(cur, latest);
  } else {
    hideUpdateBanner();
  }
  const openModal = document.querySelector('#modal-backdrop .version-modal');
  if (openModal) {
    const listEl = openModal.querySelector('.cl-list');
    const top = listEl ? listEl.scrollTop : 0;
    renderVersionModalContent(openModal);
    const nextList = openModal.querySelector('.cl-list');
    if (nextList) nextList.scrollTop = top;
  }
}

function showUpdateBanner(cur, latest) {
  let el = document.getElementById('version-update');
  if (!el) {
    el = document.createElement('div');
    el.id = 'version-update';
    el.className = 'update-card';
    el.setAttribute('role', 'status');
    el.setAttribute('aria-live', 'polite');
    el.innerHTML = '<div class="update-card-top">' +
      '<span class="update-card-icon" aria-hidden="true"><svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round"><path d="M12 19V5M5 12l7-7 7 7"/></svg></span>' +
      '<div class="update-card-body"><div class="update-card-title">' + esc(t('version.bannerTitle')) + '</div><div class="update-card-desc" id="version-update-desc"></div></div>' +
      '</div>' +
      '<div class="update-card-foot">' +
      '<button type="button" class="update-card-log" id="version-update-log">' + esc(t('version.changelog')) + '</button>' +
      '<div class="update-card-actions"><button type="button" class="update-card-later" id="version-update-later">' + esc(t('common.later')) + '</button>' +
      '<button type="button" class="update-card-now" id="version-update-now">' + esc(t('version.updateNow')) + '</button></div></div>';
    document.body.appendChild(el);
    el.querySelector('#version-update-later').addEventListener('click', function () {
      const latestInfo = frontendState.latest;
      if (latestInfo) frontendState.dismissedFor = latestInfo.full;
      hideUpdateBanner();
    });
    el.querySelector('#version-update-now').addEventListener('click', function () {
      if (frontendState.latest) reloadForFrontend(frontendState.latest);
    });
    el.querySelector('#version-update-log').addEventListener('click', function () {
      openVersionModal();
    });
  }
  document.body.classList.add('has-update-banner');
  const desc = el.querySelector('#version-update-desc');
  if (desc && cur) {
    const noteCount = latest.releases && latest.releases.length && latest.releases[0].version === latest.version ? latest.releases[0].notes.length : 0;
    const extra = noteCount > 0 ? '<span class="update-notes-hint">' + esc(t('version.notesCount', { count: noteCount })) + '</span>' : '';
    desc.innerHTML = (cur.version !== latest.version
      ? esc(cur.label) + ' <span class="update-arrow">→</span> <strong>' + esc(latest.label) + '</strong>'
      : esc(t('version.buildUpdateTo')) + ' <strong class="mono">' + esc(latest.build.slice(0, 8)) + '</strong>') + (extra ? '<span class="update-sep">·</span>' + extra : '');
  }
  const nowBtn = el.querySelector('#version-update-now');
  if (nowBtn && !frontendState.reloading) { nowBtn.disabled = false; nowBtn.textContent = t('version.updateNow'); }
  requestAnimationFrame(function () {
    const live = document.getElementById('version-update');
    if (live) document.documentElement.style.setProperty('--update-banner-h', live.offsetHeight + 'px');
  });
}

function hideUpdateBanner() {
  document.body.classList.remove('has-update-banner');
  document.documentElement.style.removeProperty('--update-banner-h');
  const el = document.getElementById('version-update');
  if (el) el.remove();
}

const CHANGELOG_TAG_CLASS = {
  feat: 'cl-tag-feat',
  improve: 'cl-tag-improve',
  fix: 'cl-tag-fix'
};

function openVersionModal() {
  const existing = document.getElementById('modal-backdrop');
  if (existing) existing.remove();
  const wrap = document.createElement('div');
  wrap.className = 'modal-backdrop cl-backdrop';
  wrap.id = 'modal-backdrop';
  wrap.innerHTML = '<div class="modal version-modal" role="dialog" aria-modal="true" aria-labelledby="cl-title"></div>';
  wrap.addEventListener('click', function (e) {
    if (e.target === wrap || e.target.closest('#cl-close-x') || e.target.closest('#cl-later') || e.target.closest('#cl-done')) {
      wrap.remove();
      return;
    }
    if (e.target.closest('#cl-update')) {
      if (frontendState.latest) reloadForFrontend(frontendState.latest);
      return;
    }
    if (e.target.closest('#cl-check')) {
      manualCheckVersion();
      return;
    }
    const varBtn = e.target.closest('[data-set-variant]');
    if (varBtn && !varBtn.disabled) {
      switchVariant(varBtn.getAttribute('data-set-variant'), wrap);
    }
  });
  document.body.appendChild(wrap);
  renderVersionModalContent(wrap.querySelector('.version-modal'));
  checkFrontendVersion(true);
}

async function switchVariant(targetVariant, wrap) {
  const variant = targetVariant === 'canary' || targetVariant === 'stable' ? targetVariant : 'auto';
  const buttons = wrap.querySelectorAll('[data-set-variant]');
  buttons.forEach(function (b) { b.disabled = true; });
  try {
    const res = await fetch('/api/variant', {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ variant })
    });
    if (!res.ok) throw new Error('switch_failed');
    location.reload();
  } catch (e) {
    buttons.forEach(function (b) { b.disabled = false; });
    toast(t('version.channelSwitchFailed'), 'error');
  }
}

function renderVersionModalContent(modal) {
  if (!modal) return;
  const cur = runningFrontend();
  const latest = frontendState.latest || cur;
  const cm = frontendState.canaryMeta || {};
  const ch = cm.channel || (cur && cur.channel) || loadedChannel();
  const hasUpdate = frontendHasUpdate();
  let releases = [];
  if (latest && Array.isArray(latest.releases) && latest.releases.length) {
    releases = latest.releases;
  } else if (latest) {
    releases = [{ version: latest.version, date: (latest.releasedAt || '').slice(0, 10), notes: [] }];
  }
  const itemsHtml = releases.map(function (rel) {
    const isCur = !!(cur && rel.version === cur.version);
    const isLatest = !!(latest && rel.version === latest.version);
    let badge = '';
    if (isCur) badge = '<span class="badge badge-green cl-status-badge">' + esc(t('version.currentBadge')) + '</span>';
    else if (isLatest) badge = '<span class="badge badge-accent cl-status-badge">' + esc(t('version.latestBadge')) + '</span>';
    const notesHtml = rel.notes.length
      ? rel.notes.map(function (n) {
          const type = CHANGELOG_TAG_CLASS[n.type] ? n.type : 'improve';
          return '<div class="cl-note"><span class="cl-tag ' + CHANGELOG_TAG_CLASS[type] + '">' + esc(t('version.tag.' + type)) + '</span><span class="cl-note-text">' + esc(releaseNoteText(n)) + '</span></div>';
        }).join('')
      : '<div class="cl-note-empty">' + esc(t('version.noNotes')) + '</div>';
    return '<section class="cl-item">' +
      '<div class="cl-item-head"><span class="cl-item-ver mono">' + esc('v' + rel.version) + '</span>' + badge +
      (rel.date ? '<time class="cl-item-date mono">' + esc(rel.date) + '</time>' : '') + '</div>' +
      '<div class="cl-notes">' + notesHtml + '</div></section>';
  }).join('');

  const summaryStatus = hasUpdate
    ? '<span class="badge badge-accent">' + esc(t('version.hasUpdate')) + '</span>'
    : '<span class="badge badge-green">' + esc(t('version.upToDate')) + '</span>';
  const footButtons = hasUpdate
    ? '<button type="button" class="btn-secondary cl-btn" id="cl-later">' + esc(t('common.later')) + '</button><button type="button" class="cl-primary-btn cl-btn" id="cl-update">' + esc(t('version.updateTo', { version: latest.label })) + '</button>'
    : '<button type="button" class="btn-secondary cl-btn" id="cl-check">' + esc(t('version.checkUpdate')) + '</button><button type="button" class="cl-primary-btn cl-btn" id="cl-done">' + esc(t('common.done')) + '</button>';

  const manualTag = cm.override && cm.override !== 'auto' ? '<span class="cl-channel-manual">' + esc(t('version.manualTag')) + '</span>' : '';
  let chAction = '';
  if (ch === 'canary' && !cm.paused) {
    chAction = '<button type="button" class="cl-channel-btn" data-set-variant="stable">' + esc(t('version.leaveCanary')) + '</button>';
  } else if (ch === 'stable' && cm.available && !cm.paused) {
    chAction = '<button type="button" class="cl-channel-btn cl-channel-join" data-set-variant="canary">' + esc(t('version.joinCanary')) + '</button>';
  } else {
    chAction = '<span class="cl-channel-off">' + esc(cm.paused ? t('version.canaryPaused') : (ch === 'canary' ? t('version.leaveCanary') : t('version.canaryClosed'))) + '</span>';
  }
  if (cm.paused && ch === 'canary') {
    chAction = '<span class="cl-channel-off">' + esc(t('version.canaryPaused')) + '</span>';
  }
  if (cm.override && cm.override !== 'auto') {
    chAction += '<button type="button" class="cl-channel-reset" data-set-variant="auto" title="' + esc(t('version.resetAutoTitle')) + '">' + esc(t('version.resetAuto')) + '</button>';
  }
  const channelRow = '<div class="cl-channel"><div class="cl-channel-left"><span>' + esc(t('version.channelLabel')) + '</span><b>' + esc(ch === 'canary' ? t('version.channel.canary') : t('version.channel.stable')) + '</b>' + manualTag + '</div><div class="cl-channel-actions">' + chAction + '</div></div>';

  modal.innerHTML =
    '<div class="cl-head"><div class="cl-head-text"><h3 class="cl-title" id="cl-title">' + esc(t('version.modalTitle')) + '</h3><p class="cl-subtitle">' + esc(t('version.modalSubtitle')) + '</p></div>' +
    '<button type="button" class="cl-close" id="cl-close-x" aria-label="' + esc(t('common.close')) + '" title="' + esc(t('common.close')) + '">✕</button></div>' +
    '<div class="cl-summary"><div class="cl-summary-vers">' + esc(t('version.currentRunning')) + ' <b class="mono">' + esc(cur ? cur.label : '—') + '</b><span class="cl-sep">·</span>' + esc(t('version.onlineLatest')) + ' <b class="mono">' + esc(latest ? latest.label : '—') + '</b></div>' + summaryStatus + '</div>' +
    channelRow +
    '<div class="cl-list">' + (itemsHtml || '<div class="cl-empty">' + esc(t('version.noReleases')) + '</div>') + '</div>' +
    '<div class="cl-foot"><span class="cl-build mono" title="' + esc(t('version.buildTitle')) + '">build ' + esc(cur && cur.build ? cur.build : '—') + '</span><div class="cl-foot-actions">' + footButtons + '</div></div>';
}

function reloadForFrontend(target) {
  if (!target || frontendState.reloading) return;
  frontendState.reloading = true;
  try { sessionStorage.setItem('meadeo_frontend_reloaded', target.full); } catch (e) {}
  const btn = document.getElementById('version-update-now');
  if (btn) { btn.disabled = true; btn.textContent = t('version.updating'); }
  const accBtn = document.getElementById('check-version-btn');
  if (accBtn) accBtn.disabled = true;
  const url = '/?_v=' + encodeURIComponent(target.build || target.full);
  setTimeout(function () {
    try { location.replace(url); } catch (e) { location.reload(); }
  }, 120);
}

function checkFrontendVersion(force) {
  const now = Date.now();
  if (!force && now - frontendState.lastCheckAt < 3000) return Promise.resolve(null);
  frontendState.lastCheckAt = now;
  return fetch('/api/version', { cache: 'no-store', credentials: 'same-origin' })
    .then(function (res) { return res.ok ? res.json() : null; })
    .then(function (data) {
      if (data && data.canary) applyCanaryStatus(data.canary);
      const info = data && (data.frontend || data.full) ? (data.frontend || data.full) : null;
      if (info) applyFrontendInfo(info);
      return info;
    })
    .catch(function () { return null; });
}

async function manualCheckVersion() {
  if (frontendState.reloading || frontendState.checkingManual) return;
  frontendState.checkingManual = true;
  const btns = [document.getElementById('check-version-btn'), document.getElementById('cl-check')].filter(Boolean);
  btns.forEach(function (b) { b.disabled = true; });
  try {
    const latest = await checkFrontendVersion(true);
    if (latest && frontendHasUpdate()) {
      toast(t('version.newFoundToast', { version: frontendState.latest.label }), 'info');
    } else if (latest) {
      toast(t('version.alreadyLatestToast', { version: runningFrontend() ? runningFrontend().label : ('v' + latest.version) }), 'success');
    } else {
      toast(t('version.checkFailedToast'), 'error');
    }
  } finally {
    frontendState.checkingManual = false;
    btns.forEach(function (b) { b.disabled = false; });
    renderFrontendVersionUI();
  }
}

let eventSource = null;
let eventRetryTimer = null;
let focusRefreshAt = 0;
const arrivals = { devices: new Set(), workspaces: new Set(), timer: 0 };

function stopEvents() {
  if (eventRetryTimer) { clearTimeout(eventRetryTimer); eventRetryTimer = 0; }
  if (eventSource) { try { eventSource.close(); } catch (e) {} eventSource = null; }
}

function applyArrivedClasses() {
  if (!arrivals.devices.size && !arrivals.workspaces.size) return;
  const viewEl = document.getElementById('view');
  if (!viewEl) return;
  viewEl.querySelectorAll('.device-card').forEach(function (card) {
    if (arrivals.devices.has(card.getAttribute('data-device-id'))) card.classList.add('card-arrived');
  });
  viewEl.querySelectorAll('.workspace-card').forEach(function (card) {
    if (arrivals.workspaces.has(card.getAttribute('data-workspace-id'))) card.classList.add('card-arrived');
  });
}

function highlightArrivals(newDevices, newWorkspaces) {
  newDevices.forEach(function (d) { if (d && d.deviceId) arrivals.devices.add(d.deviceId); });
  newWorkspaces.forEach(function (w) { if (w && w.workspaceId) arrivals.workspaces.add(w.workspaceId); });
  applyArrivedClasses();
  if (arrivals.timer) clearTimeout(arrivals.timer);
  arrivals.timer = setTimeout(function () {
    arrivals.devices.clear();
    arrivals.workspaces.clear();
    arrivals.timer = 0;
    const viewEl = document.getElementById('view');
    if (viewEl) viewEl.querySelectorAll('.card-arrived').forEach(function (el) { el.classList.remove('card-arrived'); });
  }, 2800);
}

function deviceBaseFingerprint(list) {
  return JSON.stringify((list || []).map(function (d) {
    return { deviceId: d.deviceId, name: d.name, status: d.status, epoch: d.epoch, agentEventTime: d.agentEventTime };
  }));
}

function applyLiveSnapshot(snapshot) {
  if (!snapshot || !state.session || !state.session.authenticated) return;
  if (state.loading.devices && state.loading.workspaces && state.loading.tools && !state.devices.length && !state.workspaces.length) return;
  const nextDevices = Array.isArray(snapshot.devices) ? snapshot.devices : [];
  const nextWorkspaces = Array.isArray(snapshot.workspaces) ? snapshot.workspaces : [];
  if (deviceBaseFingerprint(state.devices) === deviceBaseFingerprint(nextDevices) &&
      JSON.stringify(state.workspaces || []) === JSON.stringify(nextWorkspaces)) return;
  const previousDevices = state.devices || [];
  const previousWorkspaces = state.workspaces || [];
  const priorById = {};
  previousDevices.forEach(function (d) { if (d && d.deviceId) priorById[d.deviceId] = d; });
  const prevDeviceIds = new Set(previousDevices.map(function (d) { return d && d.deviceId; }));
  const prevWorkspaceIds = new Set(previousWorkspaces.map(function (w) { return w && w.workspaceId; }));
  const cache = loadDeviceOsCache();
  state.devices = nextDevices.map(function (item) {
    const prior = priorById[item.deviceId];
    let merged = applyDeviceOsCache(Object.assign({}, item), cache[item.deviceId]);
    if (prior && prior.os) {
      merged.os = prior.os;
      merged.osVersion = prior.osVersion;
      merged.osId = prior.osId;
      merged.osEnvironment = prior.osEnvironment;
      merged._osDone = prior._osDone;
    }
    return merged;
  });
  state.workspaces = nextWorkspaces;
  const newDevices = nextDevices.filter(function (d) { return d && d.deviceId && !prevDeviceIds.has(d.deviceId); });
  const newWorkspaces = nextWorkspaces.filter(function (w) { return w && w.workspaceId && !prevWorkspaceIds.has(w.workspaceId); });
  const selectedBefore = state.selectedWorkspaceId;
  syncWorkspaceSelection();
  const selectionChanged = state.selectedWorkspaceId !== selectedBefore;
  renderCurrentView(true);
  highlightArrivals(newDevices, newWorkspaces);
  if (state.devices.some(function (d) { return d && d.deviceId && d.status === 'online' && !d._osDone; })) hydrateDeviceOs();
  if (state.view === 'files') {
    const ws = currentWorkspace();
    if (ws && (selectionChanged || (!state.files.loaded && !state.files.loading))) openDir('.');
  }
  if (newDevices.length) {
    const first = newDevices[0];
    toast(t('live.newDevice', { name: first.name || t('live.unnamedDevice') }) + (newDevices.length > 1 ? t('live.newDeviceMore', { count: newDevices.length }) : ''), 'success');
  }
  if (newWorkspaces.length) {
    const first = newWorkspaces[0];
    toast(t('live.newWorkspace', { name: wsLabelText(first) }) + (newWorkspaces.length > 1 ? t('live.newWorkspaceMore', { count: newWorkspaces.length }) : ''), 'success');
  }
}

function connectEvents() {
  stopEvents();
  if (!window.EventSource || !state.session || !state.session.authenticated) return;
  const source = new EventSource('/api/events');
  eventSource = source;
  source.addEventListener('update', function (ev) {
    let data = null;
    try { data = JSON.parse(ev.data); } catch (e) { return; }
    applyLiveSnapshot(data);
  });
  source.addEventListener('version', function (ev) {
    let data = null;
    try { data = JSON.parse(ev.data); } catch (e) { return; }
    applyFrontendInfo(data);
    checkFrontendVersion(true);
  });
  source.onopen = function () { checkFrontendVersion(true); };
  source.addEventListener('expired', async function () {
    if (eventSource === source) stopEvents();
    try {
      const res = await fetch('/api/session');
      const session = await res.json();
      if (!session.authenticated) {
        state.session = session;
        renderLogin();
        toast(t('common.sessionExpired'), 'error');
      } else {
        connectEvents();
      }
    } catch (e) {}
  });
  source.onerror = function () {
    if (eventSource !== source) return;
    if (source.readyState === EventSource.CLOSED) {
      eventSource = null;
      if (eventRetryTimer) clearTimeout(eventRetryTimer);
      eventRetryTimer = setTimeout(function () {
        eventRetryTimer = 0;
        if (state.session && state.session.authenticated && !eventSource) connectEvents();
      }, 2500);
    }
  };
}

function silentRefresh() {
  if (!state.session || !state.session.authenticated || document.visibilityState === 'hidden') return;
  const now = Date.now();
  if (now - focusRefreshAt < 1500) return;
  focusRefreshAt = now;
  loadData(true, true);
}

function renderLogin() {
  stopEvents();
  document.title = t('login.titleDoc') + ' · Meadeo Remote';
  document.documentElement.lang = currentLocale();
  app.innerHTML = `
  <div class="bg-stage" aria-hidden="true"><span class="blob b1"></span><span class="blob b2"></span><span class="blob b3"></span></div>
  <div class="login-screen">
    <div class="login-lang-wrap">
      <button type="button" class="login-lang-btn" id="login-lang-btn" data-lang-menu-toggle="login-lang-menu" aria-label="${esc(t('login.langSwitch'))}" title="${esc(t('lang.label'))}" aria-haspopup="menu" aria-expanded="false">${ICON.globe}<span>${esc(localeName(currentLocale()))}</span>${ICON.chevronDown}</button>
      <div class="lang-menu" id="login-lang-menu" role="menu" hidden></div>
    </div>
    <div class="login-shell">
      <div class="login-copy">
        <div class="login-brand">
          <span class="brand-mark"><img src="/logo.svg" alt="Meadeo"></span>
          <span class="brand-text">Meadeo <em>Remote</em></span>
        </div>
        <div class="eyebrow">Local control center</div>
        <h1 class="login-title">${t('login.titleHtml')}</h1>
        <p class="login-sub">${esc(t('login.sub'))}</p>
        <a class="btn-primary btn-login" href="/api/login"><span>${esc(t('login.button'))}</span>${ICON.arrowRight}</a>
        <p class="login-providers">${esc(t('login.providers'))}</p>
        <div class="login-features">
          <span class="feature-chip">${ICON.monitor}<span>${esc(t('login.featDevices'))}</span></span>
          <span class="feature-chip">${ICON.folder}<span>${esc(t('login.featWorkspaces'))}</span></span>
          <span class="feature-chip">${ICON.tool}<span>${esc(t('login.featTools'))}</span></span>
          <span class="feature-chip">${ICON.shield}<span>${esc(t('login.featSecurity'))}</span></span>
        </div>
        <p class="login-foot">${esc(t('login.foot'))} <span class="js-frontend-version mono">—</span></p>
      </div>
      <div class="login-preview" aria-hidden="true">
        <div class="preview-glow"></div>
        <div class="preview-card pc-device">
          <div class="pc-head"><span class="dot online"></span><span>Meadeo Mac</span><span class="badge badge-green">${esc(t('common.online'))}</span></div>
          <div class="pc-meta">device · 9251f2e0…</div>
          <div class="pulse-line"><span></span><span></span><span></span><span></span><span></span><span></span><span></span><span></span></div>
        </div>
        <div class="preview-card pc-workspace">
          <div class="pc-label">Workspace</div>
          <div class="pc-path">~/projects/feature/ai_home</div>
          <div class="chips"><span class="perm-chip read">read</span><span class="perm-chip write">write</span><span class="perm-chip exec">exec</span></div>
        </div>
        <div class="preview-card pc-tools">
          <div class="pc-label">Tools</div>
          <div class="tool-pills"><span>list_directory</span><span>read_file</span><span>start_process</span><span>start_search</span></div>
        </div>
      </div>
    </div>
  </div>`;
  renderFrontendVersionUI();
  renderLangMenu();
}

function navItem(view, ic) {
  return '<button class="nav-item" data-view="' + view + '">' + ic + '<span>' + esc(t('nav.' + view)) + '</span></button>';
}

function renderShell() {
  const acc = state.session.account || {};
  const display = acc.displayName || acc.username || 'Member';
  app.innerHTML = `
  <div class="bg-stage" aria-hidden="true"><span class="blob b1"></span><span class="blob b2"></span><span class="blob b3"></span></div>
  <div class="shell">
    <aside class="sidebar">
      <div class="side-brand">
        <span class="brand-mark"><img src="/logo.svg" alt="Meadeo"></span>
        <span class="brand-text">Meadeo <em>Remote</em></span>
      </div>
      <nav class="nav" id="nav" aria-label="${esc(t('nav.label'))}">
        <span class="nav-indicator" id="nav-indicator" aria-hidden="true"></span>
        ${navItem('overview', ICON.grid)}
        ${navItem('devices', ICON.monitor)}
        ${navItem('workspaces', ICON.folder)}
        ${navItem('files', ICON.file)}
        ${navItem('tools', ICON.tool)}
        ${navItem('calls', ICON.history)}
        ${navItem('account', ICON.user)}
      </nav>
      <div class="side-foot">
        <button class="account-chip" data-view="account" title="${esc(t('nav.account'))}">
          ${avatarHtml(acc, 'avatar')}
          <span class="account-meta">
            <span class="account-name">${esc(display)}</span>
            <span class="account-user"><span class="dot online"></span>${esc(acc.username || 'member')}</span>
          </span>
        </button>
        <button class="version-chip" id="sidebar-version" type="button" data-open-changelog title="${esc(t('version.viewDetailsTitle'))}">
          <span class="version-dot" aria-hidden="true"></span>
          <span class="version-chip-ver mono js-frontend-version">—</span>
          <span class="version-chip-canary" id="sidebar-canary-badge" hidden>${esc(t('version.canaryBadge'))}</span>
          <span class="version-chip-build mono js-frontend-build"></span>
          <span class="version-chip-state" id="sidebar-version-state">${esc(t('common.latest'))}</span>
        </button>
      </div>
    </aside>
    <div class="main-wrap">
      <header class="topbar">
        <div>
          <div class="top-eyebrow" id="page-eyebrow"></div>
          <h1 class="top-title" id="page-title"></h1>
          <p class="top-sub" id="page-sub"></p>
        </div>
        <div class="top-actions">
          <span class="conn-pill" title="${esc(t('common.connectedTitle'))}"><span class="dot online"></span><span>${esc(t('common.connected'))}</span></span>
          <div class="lang-wrap">
            <button class="icon-btn lang-btn" id="lang-btn" type="button" title="${esc(t('lang.label'))}" aria-label="${esc(t('lang.label'))}" aria-haspopup="menu" aria-expanded="false">${ICON.globe}</button>
            <div class="lang-menu" id="lang-menu" role="menu" hidden></div>
          </div>
          <button class="icon-btn" id="refresh-btn" title="${esc(t('shell.refreshData'))}" aria-label="${esc(t('shell.refreshData'))}">${ICON.refresh}</button>
        </div>
      </header>
      <main class="view" id="view"></main>
    </div>
  </div>`;
  app.querySelectorAll('.nav-item').forEach(function (btn) {
    btn.addEventListener('click', function () { switchView(btn.getAttribute('data-view')); });
  });
  const chip = app.querySelector('.account-chip');
  if (chip) chip.addEventListener('click', function () { switchView('account'); });
  const refresh = document.getElementById('refresh-btn');
  if (refresh) refresh.addEventListener('click', function () { refreshAll(); });
  const langBtn = document.getElementById('lang-btn');
  if (langBtn) langBtn.addEventListener('click', function (e) {
    e.stopPropagation();
    const menu = document.getElementById('lang-menu');
    if (!menu) return;
    const open = menu.hidden;
    closeLangMenusExcept(menu);
    if (open) renderLangMenu();
    menu.hidden = !open;
    langBtn.setAttribute('aria-expanded', open ? 'true' : 'false');
  });
  updateNavIndicator();
  switchView('overview', true);
}

function updateNavIndicator() {
  const active = app.querySelector('.nav-item.active');
  const indicator = document.getElementById('nav-indicator');
  const nav = document.getElementById('nav');
  if (!active || !indicator || !nav) return;
  if (window.innerWidth <= 860) { indicator.style.opacity = '0'; return; }
  indicator.style.opacity = '1';
  const navRect = nav.getBoundingClientRect();
  const rect = active.getBoundingClientRect();
  indicator.style.height = rect.height + 'px';
  indicator.style.transform = 'translateY(' + (rect.top - navRect.top) + 'px)';
}

function switchView(view, initial) {
  if (!state.session || !state.session.authenticated) return;
  state.view = view;
  app.querySelectorAll('.nav-item').forEach(function (b) {
    b.classList.toggle('active', b.getAttribute('data-view') === view);
  });
  updateNavIndicator();
  const meta = viewMeta(view);
  document.title = meta.title + ' · Meadeo Remote';
  const te = document.getElementById('page-eyebrow');
  const tt = document.getElementById('page-title');
  const ts = document.getElementById('page-sub');
  if (te) te.textContent = meta.eyebrow;
  if (tt) {
    tt.textContent = meta.title;
    if (!initial) { tt.style.animation = 'none'; void tt.offsetWidth; tt.style.animation = ''; }
  }
  if (ts) ts.textContent = meta.sub || '';
  renderCurrentView();
  if (view === 'files' && !state.files.loaded && currentWorkspace()) openDir('.');
  if (view === 'calls') loadCalls();
}

function renderCurrentView(silent) {
  const viewEl = document.getElementById('view');
  if (!viewEl) return;
  viewEl.classList.toggle('live-render', !!silent);
  const map = { overview: renderOverview, devices: renderDevices, workspaces: renderWorkspaces, files: renderFiles, tools: renderTools, calls: renderCalls, account: renderAccount };
  const fn = map[state.view] || renderOverview;
  viewEl.innerHTML = fn();
  afterRender(state.view, !!silent);
}

function afterRender(view, silent) {
  renderFrontendVersionUI();
  applyArrivedClasses();
  animateCounters(!!silent);
  if (view === 'files') bindFiles();
  if (view === 'tools') bindTools();
  if (view === 'calls') bindCalls();
  if (view === 'account') bindAccount();
}

function animateCounters(instant) {
  const els = app.querySelectorAll('[data-count]');
  if (!els.length) return;
  const reduce = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  els.forEach(function (el) {
    const target = Number(el.getAttribute('data-count')) || 0;
    if (reduce || instant) { el.textContent = String(target); return; }
    const start = performance.now();
    const dur = 680;
    function tick(now) {
      const t = Math.min(1, (now - start) / dur);
      const eased = 1 - Math.pow(1 - t, 3);
      el.textContent = String(Math.round(target * eased));
      if (t < 1) requestAnimationFrame(tick); else el.textContent = String(target);
    }
    requestAnimationFrame(tick);
  });
}

function errorBox(message) {
  return '<div class="error-box">' + ICON.alert + '<span>' + esc(message) + '</span></div>';
}

function emptyState(title, text) {
  return '<div class="empty">' + ICON.info + '<div><div style="font-weight:700;color:var(--ink);margin-bottom:3px">' + esc(title) + '</div><div style="font-size:12px">' + esc(text) + '</div></div></div>';
}

function skeletonCards(n) {
  let html = '<div class="card-grid">';
  for (let i = 0; i < n; i++) {
    html += '<div class="card" style="padding:18px 19px"><div style="display:flex;gap:10px;align-items:center;margin-bottom:14px"><span class="skeleton" style="width:38px;height:38px;border-radius:12px"></span><div style="flex:1"><div class="skeleton" style="width:52%;height:12px;margin-bottom:7px"></div><div class="skeleton" style="width:34%;height:10px"></div></div></div><div class="skeleton" style="height:10px;margin-bottom:8px"></div><div class="skeleton" style="width:74%;height:10px;margin-bottom:8px"></div><div class="skeleton" style="width:58%;height:10px"></div></div>';
  }
  html += '</div>';
  return html;
}

function loadDeviceOsCache() {
  try { return JSON.parse(window.localStorage.getItem('meadeo_device_os') || '{}') || {}; } catch (e) { return {}; }
}
function storeDeviceOsValue(id, meta) {
  if (!id || !meta) return;
  try {
    var cache = loadDeviceOsCache();
    cache[id] = { os: meta.os || '', osVersion: meta.osVersion || '', osId: meta.osId || '', osEnvironment: meta.osEnvironment || '' };
    window.localStorage.setItem('meadeo_device_os', JSON.stringify(cache));
  } catch (e) {}
}
function osIconSvg(kind, osId) {
  return ICON[deviceOsIconKey(kind, osId)] || ICON.monitor;
}
function findDevice(deviceId) {
  return (state.devices || []).filter(function (d) { return d && d.deviceId === deviceId; })[0] || null;
}
let deviceOsPromise = null;
function hydrateDeviceOs() {
  if (deviceOsPromise) return deviceOsPromise;
  var pending = (state.devices || []).filter(function (d) {
    return d && d.deviceId && d.status === 'online' && !d._osDone;
  });
  if (!pending.length) return Promise.resolve();
  pending.forEach(function (d) { d._osLoading = true; });
  deviceOsPromise = Promise.all(pending.map(function (d) {
    return callTool('get_device_info', { deviceId: d.deviceId }).then(function (info) {
      if (info) {
        if (info.os) d.os = info.os;
        if (info.osVersion) d.osVersion = info.osVersion;
        if (info.osId) d.osId = info.osId;
        if (info.osEnvironment) d.osEnvironment = info.osEnvironment;
        storeDeviceOsValue(d.deviceId, { os: d.os, osVersion: d.osVersion, osId: d.osId, osEnvironment: d.osEnvironment });
      }
    }).catch(function () {}).then(function () {
      d._osDone = true;
      d._osLoading = false;
    });
  })).then(function () {
    deviceOsPromise = null;
    if (state.session && state.session.authenticated &&
        (state.view === 'overview' || state.view === 'devices' || state.view === 'workspaces')) renderCurrentView(true);
    if (state.session && state.session.authenticated &&
        (state.devices || []).some(function (d) { return d && d.deviceId && d.status === 'online' && !d._osDone; })) {
      return hydrateDeviceOs();
    }
  });
  return deviceOsPromise;
}
function deviceCard(d, i, base) {
  base = base || 0;
  const online = d.status === 'online';
  const id = d.deviceId || '';
  const osKind = deviceOsKind(d.os, d.osId);
  const osTitle = deviceOsTitle(d);
  const osSub = deviceOsSub(d);
  const subText = osSub + ' · epoch ' + (d.epoch == null ? '—' : d.epoch);
  return '<article class="card hover device-card stagger" style="--i:' + (base + i) + '" data-device-id="' + esc(id) + '">' +
    '<div class="device-head">' +
      '<span class="' + deviceIconClass(d) + '"' + (osTitle ? ' title="' + esc(osTitle) + '" aria-label="' + esc(osTitle) + '"' : '') + '>' + osIconSvg(osKind, d.osId) + '</span>' +
      '<div style="min-width:0"><div class="device-name" title="' + esc(d.name || t('devices.unnamed')) + '">' + esc(d.name || t('devices.unnamed')) + '</div><div class="device-sub" title="' + esc(subText) + '">' + esc(subText) + '</div></div>' +
      '<span class="badge ' + (online ? 'badge-green' : 'badge-gray') + '"><span class="dot ' + (online ? 'online' : 'offline') + '"></span>' + (online ? t('common.online') : t('common.offline')) + '</span>' +
    '</div>' +
    '<div class="device-rows">' +
      '<div class="device-row"><span>' + esc(t('devices.deviceId')) + '</span><span class="val"><span class="mono">' + esc(shortId(id)) + '</span><button class="copy-btn" data-copy="' + esc(id) + '" title="' + esc(t('common.copyDeviceId')) + '" aria-label="' + esc(t('common.copyDeviceId')) + '">' + ICON.copy + '</button></span></div>' +
      '<div class="device-row"><span>' + esc(t('devices.eventReporting')) + '</span><span class="val">' + (d.agentEventTime ? t('devices.enabled') : t('devices.disabled')) + '</span></div>' +
      '<div class="device-row"><span>' + esc(t('devices.connectionStatus')) + '</span><span class="val">' + (online ? t('devices.liveOnline') : t('devices.waitingReconnect')) + '</span></div>' +
    '</div>' +
  '</article>';
}

function workspaceCard(w, i, base) {
  base = base || 0;
  const perms = Array.isArray(w.permissions) ? w.permissions : String(w.permissions || '').split(',').filter(Boolean);
  const path = workspacePath(w) || '—';
  const confirmed = w.rootStatus === 'confirmed';
  const canBrowse = confirmed && !!w.workspaceId;
  const device = findDevice(w.deviceId);
  const osKind = deviceOsKind(device && device.os, device && device.osId);
  const osName = deviceOsLabel(osKind);
  const osTitle = (device && deviceOsTitle(device)) || osName || '';
  const deviceTitle = device && device.name ? device.name + (osTitle ? ' · ' + osTitle : '') : osTitle;
  const label = workspaceLabel(w);
  const updatedRaw = w.updatedAt || w.registeredAt;
  const updated = formatRelative(updatedRaw);
  const updatedTitle = formatDate(updatedRaw);
  const deviceVal = '<span class="' + deviceOsIconClass(device) + '"' + (osTitle ? ' title="' + esc(osTitle) + '" aria-label="' + esc(osTitle) + '"' : ' aria-hidden="true"') + '>' + osIconSvg(osKind, device && device.osId) + '</span>' +
    (device && device.name ? '<span class="device-name-mini" title="' + esc(deviceTitle) + '">' + esc(device.name) + '</span>' : '') +
    '<span class="mono ws-device-id" title="' + esc(w.deviceId || '') + '">' + esc(shortId(w.deviceId)) + '</span>';
  return '<article class="card hover workspace-card stagger" style="--i:' + (base + i) + '" data-workspace-id="' + esc(w.workspaceId || '') + '">' +
    '<div class="ws-label">' +
      ICON.folder +
      '<span class="ws-label-text" title="' + esc(label) + '">' + esc(label) + '</span>' +
      '<span class="badge ' + (confirmed ? 'badge-green' : 'badge-amber') + '">' + (confirmed ? t('ws.confirmed') : esc(w.rootStatus || w.status || t('ws.pending'))) + '</span>' +
    '</div>' +
    '<div class="ws-path" title="' + esc(path) + '"><span class="ws-path-text">' + esc(path) + '</span></div>' +
    '<div class="ws-meta">' +
      '<div class="ws-perms">' + perms.map(function (p) { return '<span class="perm-chip ' + esc(p) + '">' + esc(p) + '</span>'; }).join('') + '</div>' +
      (w.workspaceId ? '<span class="chip mono ws-ws-id" title="' + esc(w.workspaceId) + '">' + esc(shortId(w.workspaceId)) + '</span>' : '') +
    '</div>' +
    '<div class="device-rows ws-rows">' +
      '<div class="device-row ws-device-row"><span class="ws-row-label">' + esc(t('ws.device')) + '</span><span class="val">' + deviceVal + '</span></div>' +
      '<div class="device-row ws-updated-row"><span class="ws-row-label">' + esc(t('ws.updatedAt')) + '</span><span class="val ws-time-val" title="' + esc(updatedTitle) + '">' + esc(updated) + '</span></div>' +
    '</div>' +
    '<button class="btn-secondary ws-open-btn" data-open-workspace="' + esc(w.workspaceId || '') + '"' +
      (canBrowse ? '' : ' disabled title="' + esc(t('ws.browseDisabled')) + '"') +
      '>' + ICON.folder + '<span>' + esc(t('ws.browseFiles')) + '</span>' + ICON.chevronRight + '</button>' +
  '</article>';
}

function renderOverview() {
  const acc = (state.session && state.session.account) || {};
  const display = acc.displayName || acc.username || 'Member';
  const hour = new Date().getHours();
  const greet = hour < 6 ? t('overview.greetNight') : hour < 12 ? t('overview.greetMorning') : hour < 18 ? t('overview.greetAfternoon') : t('overview.greetEvening');
  const loading = state.loading;
  const errors = state.errors;
  const devices = state.devices;
  const workspaces = state.workspaces;
  const tools = state.tools;
  const online = devices.filter(function (d) { return d.status === 'online'; }).length;
  const devicesLoading = loading.devices && !devices.length;
  const wsLoading = loading.workspaces && !workspaces.length;
  const toolsLoading = loading.tools && !tools.length;
  const heroLine = devicesLoading ? t('overview.heroSyncing') : (online > 0 ? t('overview.heroOnline', { count: online }) : t('overview.heroOffline'));
  const statValue = function (value, isLoading, err) {
    if (isLoading) return '<span class="skeleton" style="display:inline-block;width:42px;height:28px;vertical-align:middle"></span>';
    if (err) return '—';
    return '<span data-count="' + value + '">0</span>';
  };
  return `
  <section class="card hero-card stagger" style="--i:0">
    <div class="hero-copy">
      <div class="eyebrow" style="margin-bottom:10px">Connected</div>
      <h2 class="hero-greeting">${greet}，${esc(display)}</h2>
      <p class="hero-sub">${esc(heroLine)}</p>
    </div>
    <div class="hero-orb">${ICON.sparkles}</div>
  </section>

  <section class="stat-grid">
    <div class="card hover stat-card stagger" style="--i:1">
      <div class="stat-top"><span class="stat-icon green">${ICON.wifi}</span><span class="badge badge-green">${t('overview.statLive')}</span></div>
      <div class="stat-value">${statValue(online, devicesLoading, errors.devices)}</div>
      <div class="stat-label">${t('overview.statOnlineDevices')}</div>
      <div class="stat-hint">${errors.devices ? t('common.syncFailed') : devicesLoading ? t('common.loading') : t('overview.deviceCountHint', { count: devices.length })}</div>
    </div>
    <div class="card hover stat-card stagger" style="--i:2">
      <div class="stat-top"><span class="stat-icon violet">${ICON.layers}</span></div>
      <div class="stat-value">${statValue(workspaces.length, wsLoading, errors.workspaces)}</div>
      <div class="stat-label">${t('overview.statWorkspaces')}</div>
      <div class="stat-hint">${errors.workspaces ? t('common.syncFailed') : wsLoading ? t('common.loading') : t('overview.authorizedHint')}</div>
    </div>
    <div class="card hover stat-card stagger" style="--i:3">
      <div class="stat-top"><span class="stat-icon">${ICON.tool}</span></div>
      <div class="stat-value">${statValue(tools.length, toolsLoading, errors.tools)}</div>
      <div class="stat-label">${t('overview.statTools')}</div>
      <div class="stat-hint">${errors.tools ? t('common.syncFailed') : toolsLoading ? t('common.loading') : 'MCP tools'}</div>
    </div>
    <div class="card hover stat-card stagger" style="--i:4">
      <div class="stat-top"><span class="stat-icon sky">${ICON.shield}</span></div>
      <div class="stat-value" style="font-size:22px;letter-spacing:-.3px">${t('common.connected')}</div>
      <div class="stat-label">${t('overview.statSession')}</div>
      <div class="stat-hint">${t('overview.oauthAutoRenew')}</div>
    </div>
  </section>

  <div class="section-head stagger" style="--i:5">
    <h3 class="section-title">${t('nav.devices')} <span class="count">${devicesLoading ? '…' : devices.length}</span></h3>
    <button class="section-link" data-goto="devices">${t('common.viewAll')} ${ICON.chevronRight}</button>
  </div>
  ${devicesLoading ? skeletonCards(2) : errors.devices && !devices.length ? errorBox(errors.devices) : devices.length ? '<div class="card-grid">' + devices.map(function (d, i) { return deviceCard(d, i, 6); }).join('') + '</div>' : emptyState(t('devices.emptyTitle'), t('devices.emptyBody'))}

  <div class="section-head stagger" style="--i:7">
    <h3 class="section-title">${t('nav.workspaces')} <span class="count">${wsLoading ? '…' : workspaces.length}</span></h3>
    <button class="section-link" data-goto="workspaces">${t('common.viewAll')} ${ICON.chevronRight}</button>
  </div>
  ${wsLoading ? skeletonCards(1) : errors.workspaces && !workspaces.length ? errorBox(errors.workspaces) : workspaces.length ? '<div class="card-grid">' + workspaces.map(function (w, i) { return workspaceCard(w, i, 8); }).join('') + '</div>' : emptyState(t('ws.emptyTitle'), t('ws.emptyBody'))}

  <div class="section-head stagger" style="--i:10">
    <h3 class="section-title">${t('overview.quickEntry')}</h3>
  </div>
  <div class="quick-grid">
    <button class="card hover quick-card stagger" style="--i:11" data-goto="files">
      <span class="quick-icon">${ICON.file}</span>
      <span><span class="quick-title" style="display:block">${t('ws.browseFiles')}</span><span class="quick-desc">${t('overview.previewOnline')}</span></span>
      <span class="quick-arrow">${ICON.chevronRight}</span>
    </button>
    <button class="card hover quick-card stagger" style="--i:12" data-goto="tools">
      <span class="quick-icon">${ICON.tool}</span>
      <span><span class="quick-title" style="display:block">${t('overview.viewTools')}</span><span class="quick-desc">${tools.length ? t('overview.mcpToolsCount', { count: tools.length }) : t('overview.allMcpTools')}</span></span>
      <span class="quick-arrow">${ICON.chevronRight}</span>
    </button>
    <button class="card hover quick-card stagger" style="--i:13" data-goto="account">
      <span class="quick-icon">${ICON.user}</span>
      <span><span class="quick-title" style="display:block">${t('overview.accountSession')}</span><span class="quick-desc">${t('view.account.sub')}</span></span>
      <span class="quick-arrow">${ICON.chevronRight}</span>
    </button>
    <button class="card hover quick-card stagger" style="--i:14" data-goto="calls">
      <span class="quick-icon">${ICON.history}</span>
      <span><span class="quick-title" style="display:block">${t('overview.callsQuick')}</span><span class="quick-desc">${t('overview.callsQuickDesc')}</span></span>
      <span class="quick-arrow">${ICON.chevronRight}</span>
    </button>
  </div>
  <div class="overview-version" data-open-changelog role="button" tabindex="0" title="${esc(t('version.viewDetailsTitle'))}"><span class="overview-version-label">${t('version.overviewLabel')}</span><span class="mono js-frontend-version">—</span><span class="overview-version-sep">·</span><span class="mono overview-version-build js-frontend-build"></span></div>`;
}

function renderDevices() {
  const loading = state.loading.devices && !state.devices.length;
  const err = state.errors.devices;
  return `
  <div class="section-head stagger" style="--i:0;margin-top:4px">
    <h3 class="section-title">${t('devices.allDevices')} <span class="count">${loading ? '…' : state.devices.length}</span></h3>
    <span class="chip">${ICON.wifi}<span>${t('devices.onlineCount', { count: state.devices.filter(function (d) { return d.status === 'online'; }).length })}</span></span>
  </div>
  ${loading ? skeletonCards(3) : err && !state.devices.length ? errorBox(err) : state.devices.length ? '<div class="card-grid">' + state.devices.map(function (d, i) { return deviceCard(d, i, 1); }).join('') + '</div>' : emptyState(t('devices.emptyTitle'), t('devices.emptyBody'))}`;
}

function renderWorkspaces() {
  const loading = state.loading.workspaces && !state.workspaces.length;
  const err = state.errors.workspaces;
  return `
  <div class="section-head stagger" style="--i:0;margin-top:4px">
    <h3 class="section-title">${t('ws.allAuthorized')} <span class="count">${loading ? '…' : state.workspaces.length}</span></h3>
    <span class="chip">${ICON.lock}<span>${t('ws.controlledAccess')}</span></span>
  </div>
  ${loading ? skeletonCards(2) : err && !state.workspaces.length ? errorBox(err) : state.workspaces.length ? '<div class="card-grid">' + state.workspaces.map(function (w, i) { return workspaceCard(w, i, 1); }).join('') + '</div>' : emptyState(t('ws.emptyTitle'), t('ws.emptyBody'))}`;
}

function parentPath(p) {
  if (!p || p === '.') return '.';
  const idx = p.lastIndexOf('/');
  return idx < 0 ? '.' : p.slice(0, idx);
}

const previewSession = createPreviewSession(function (path, offset, length) {
  return callTool('read_file', { path: path, offset: offset, length: length });
}, { locale: currentLocale });

function updatePreviewProgress(p) {
  p = p || state.files.preview;
  if (!p) return;
  const info = previewChunkInfo(p);
  const bar = app.querySelector('.preview-progress span');
  if (bar) bar.style.width = Math.max(info.pct, 1.5) + '%';
  const prog = app.querySelector('.preview-progress');
  if (prog) prog.setAttribute('aria-valuenow', String(info.pct));
  const label = app.querySelector('.preview-footinfo');
  if (label) label.innerHTML = esc(t('preview.loadedPrefix')) + ' <b>' + esc(formatBytes(info.loaded)) + '</b> / ' + esc(formatBytes(info.total)) + ' · ' + info.pct + '%';
}

function previewHeadHtml(p, actions) {
  return '<div class="preview-head">' +
    '<span class="preview-fileicon" aria-hidden="true">' + ICON.file + '</span>' +
    '<div class="preview-headtext">' +
      '<div class="preview-title" title="' + esc(p.path || '') + '">' + esc(previewFileName(p.path)) + '</div>' +
      (p.path ? '<div class="preview-subpath" title="' + esc(p.path) + '">' + esc(p.path) + '</div>' : '') +
    '</div>' +
    '<div class="preview-actions">' + (actions || '') + '</div>' +
  '</div>';
}

function previewInnerHtml() {
  const p = state.files.preview;
  const ui = state.files.ui;
  if (!p) {
    return '<div class="preview-empty">' + ICON.file + '<div><div style="font-weight:650;color:var(--muted);margin-bottom:3px">' + esc(t('preview.emptyTitle')) + '</div><div>' + esc(t('preview.emptyHint')) + '</div></div></div>';
  }
  const closeBtn = '<button class="preview-close" id="preview-close" aria-label="' + esc(t('preview.closeAria')) + '" title="' + esc(t('preview.closeAria')) + '">' + ICON.x + '</button>';
  if (p.loading) {
    return previewHeadHtml(p, closeBtn) + '<div class="preview-loading"><div class="skeleton"></div><div class="skeleton"></div><div class="skeleton"></div><div class="skeleton"></div><div class="skeleton"></div><div class="skeleton"></div></div>';
  }
  if (p.error) {
    return previewHeadHtml(p, closeBtn) + '<div class="preview-error">' + errorBox(p.error) + '<button class="btn-secondary" id="preview-retry">' + esc(t('preview.reload')) + '</button></div>';
  }
  const isText = p.encoding === 'utf-8' || p.contentType === 'text';
  if (!isText) {
    return previewHeadHtml(p, closeBtn) +
      '<div class="preview-empty">' + ICON.file + '<div><div style="font-weight:650;color:var(--muted);margin-bottom:3px">' + esc(t('preview.binaryTitle')) + '</div><div>' + esc(t('preview.binaryHint')) + (p.size != null ? ' · ' + esc(formatBytes(p.size)) : '') + '</div></div></div>';
  }
  const content = typeof p.content === 'string' ? p.content : '';
  const info = previewChunkInfo(p);
  const total = info.total;
  const loaded = info.loaded;
  const hasMore = info.hasMore;
  const lines = previewLineCount(content);
  const pct = info.pct;
  const copyBtn = '<button class="preview-tool" id="preview-copy" data-label="1" title="' + esc(t('preview.copyLoaded')) + '" aria-label="' + esc(t('preview.copyContent')) + '">' + ICON.copy + '<span>' + esc(t('common.copy')) + '</span></button>';
  const wrapBtn = '<button class="preview-tool toggle' + (ui.wrap ? ' on' : '') + '" id="preview-wrap" aria-pressed="' + (ui.wrap ? 'true' : 'false') + '" title="' + esc(ui.wrap ? t('preview.wrapOff') : t('preview.wrapOn')) + '">' + ICON.wrap + '<span>' + esc(t('preview.wrapShort')) + '</span></button>';
  const expandBtn = '<button class="preview-tool icon' + (ui.expanded ? ' on' : '') + '" id="preview-expand" aria-pressed="' + (ui.expanded ? 'true' : 'false') + '" title="' + esc(ui.expanded ? t('preview.collapseTitle') : t('preview.expandTitle')) + '" aria-label="' + esc(ui.expanded ? t('preview.collapseShort') : t('preview.expandTitle')) + '">' + (ui.expanded ? ICON.collapse : ICON.expand) + '</button>';
  const actions = (content ? copyBtn : '') + wrapBtn + expandBtn + closeBtn;
  const body = content
    ? '<div class="preview-body code-scroll ' + (ui.wrap ? 'wrap' : 'nowrap') + '">' + renderCodeHtml(content) + '</div>'
    : '<div class="preview-empty">' + ICON.file + '<div><div style="font-weight:650;color:var(--muted);margin-bottom:3px">' + esc(t('preview.emptyFileTitle')) + '</div><div>' + esc(t('preview.emptyFileHint')) + '</div></div></div>';
  let foot = '';
  if (hasMore) {
    const remain = info.remain;
    const chunk = info.chunk;
    const canLoadAll = info.canLoadAll;
    foot = '<div class="preview-foot">' +
      '<div class="preview-progress" role="progressbar" aria-valuemin="0" aria-valuemax="100" aria-valuenow="' + pct + '" aria-label="' + esc(t('preview.loadRatioAria')) + '"><span style="width:' + Math.max(pct, 1.5) + '%"></span></div>' +
      '<div class="preview-footrow">' +
        '<span class="preview-footinfo">' + esc(t('preview.loadedPrefix')) + ' <b>' + esc(formatBytes(loaded)) + '</b> / ' + esc(formatBytes(total)) + ' · ' + pct + '%</span>' +
        '<div class="preview-footbtns">' +
          (canLoadAll ? '<button class="preview-linkbtn" id="preview-loadall"' + (p.loadingMore ? ' disabled' : '') + '>' + esc(t('preview.loadAll')) + '</button>' : '') +
          '<button class="preview-more" id="preview-more"' + (p.loadingMore ? ' disabled' : '') + '>' + (p.loadingMore ? '<span class="spinner" aria-hidden="true"></span>' + esc(t('common.loading')) : esc(t('preview.loadMore')) + ' <small>+' + esc(formatBytes(chunk)) + '</small>') + '</button>' +
        '</div>' +
      '</div>' +
      (p.moreError ? '<div class="preview-moreerr">' + ICON.alert + '<span>' + esc(p.moreError) + '</span><button class="preview-linkbtn" id="preview-moreretry">' + esc(t('common.retry')) + '</button></div>' : '') +
    '</div>';
  }
  return previewHeadHtml(p, actions) +
    '<div class="preview-meta">' +
      '<span class="badge badge-accent">TEXT</span>' +
      '<span class="chip">' + esc(formatBytes(total)) + '</span>' +
      (p.mode != null ? '<span class="chip mono">' + Number(p.mode).toString(8).padStart(3, '0') + '</span>' : '') +
      '<span class="preview-stats">' + (lines ? esc(t('preview.linesCount', { count: lines })) : esc(t('preview.noContent'))) + (hasMore ? ' · ' + esc(t('preview.pagedLoading')) : (content ? ' · ' + esc(t('preview.allLoaded')) : '')) + '</span>' +
    '</div>' +
    body + foot;
}

function renderFiles() {
  const ws = currentWorkspace();
  if (!ws) {
    const body = state.loading.workspaces
      ? '<div class="file-list-skeleton"><div class="skeleton"></div><div class="skeleton"></div><div class="skeleton"></div></div>'
      : emptyState(t('files.noWorkspacesTitle'), t('files.noWorkspacesHint')) +
        '<button class="btn-secondary" data-goto="workspaces" style="width:100%;margin-bottom:10px">' + esc(t('files.viewWorkspaces')) + '</button>';
    return '<section class="card files-panel stagger" style="--i:0">' + body + '</section>';
  }
  const f = state.files;
  const wsLabel = workspaceLabel(ws);
  const wsPath = workspacePath(ws);
  const rootTitle = t('files.rootTitle', { path: wsPath });
  const crumbs = [];
  if (f.path === '.') {
    crumbs.push({ label: wsLabel, path: '.', current: true, root: true, title: rootTitle });
  } else {
    crumbs.push({ label: wsLabel, path: '.', current: false, root: true, title: rootTitle });
    const parts = f.path.split('/');
    let acc = '';
    parts.forEach(function (p, idx) {
      acc = acc ? acc + '/' + p : p;
      crumbs.push({ label: p, path: acc, current: idx === parts.length - 1, title: wsPath + '/' + acc });
    });
  }
  const entries = f.entries.slice().sort(function (a, b) {
    const ad = a.type === 'directory' ? 0 : 1;
    const bd = b.type === 'directory' ? 0 : 1;
    if (ad !== bd) return ad - bd;
    return String(a.path).localeCompare(String(b.path));
  });
  let listHtml = '';
  if (f.loading) {
    listHtml = '<div class="file-list-skeleton"><div class="skeleton"></div><div class="skeleton"></div><div class="skeleton"></div><div class="skeleton"></div><div class="skeleton"></div></div>';
  } else if (f.error) {
    listHtml = '<div style="padding:14px 4px">' + errorBox(f.error) + '<button class="btn-secondary" id="files-retry" style="margin-top:12px;width:100%">' + esc(t('common.retry')) + '</button></div>';
  } else if (!entries.length) {
    listHtml = emptyState(t('files.emptyDirTitle'), t('files.emptyDirHint'));
  } else {
    listHtml = '<div class="file-list">' + entries.map(function (entry) {
      const name = String(entry.path).split('/').pop();
      const isDir = entry.type === 'directory';
      const selected = f.preview && f.preview.path === entry.path ? ' selected' : '';
      const attr = isDir ? 'data-dir' : 'data-file';
      const typeText = isDir ? t('files.typeDir') : entry.type === 'unavailable' ? t('files.typeUnavailable') : t('files.typeFile');
      return '<button class="file-row' + selected + '" ' + attr + '="' + esc(entry.path) + '">' +
        '<span class="file-icon' + (isDir ? ' dir' : '') + '">' + (isDir ? ICON.folder : ICON.file) + '</span>' +
        '<span class="file-name">' + esc(name) + '</span>' +
        '<span class="file-type">' + typeText + '</span>' +
        (isDir ? '<span class="chev">' + ICON.chevronRight + '</span>' : '') +
      '</button>';
    }).join('') + '</div>';
  }
  const wsOptions = (state.workspaces || []).map(function (w) {
    return '<option value="' + esc(w.workspaceId) + '"' + (w.workspaceId === ws.workspaceId ? ' selected' : '') + '>' + esc(workspaceOptionText(w)) + '</option>';
  }).join('');
  const wsControl = (state.workspaces || []).length > 1
    ? '<div class="ws-select-wrap"><select id="files-workspace-select" class="ws-select" aria-label="' + esc(t('files.switchWsAria')) + '">' + wsOptions + '</select><span class="ws-select-chev" aria-hidden="true">' + ICON.chevronDown + '</span></div>'
    : '<span class="files-ws-name">' + esc(wsLabel) + '</span>';
  const scopeBadge = ws.rootStatus && ws.rootStatus !== 'confirmed'
    ? '<span class="badge badge-amber files-ws-scope">' + esc(ws.rootStatus || t('ws.pending')) + '</span>'
    : '<span class="badge badge-green files-ws-scope">' + ICON.lock + '<span>' + esc(t('files.authorizedScope')) + '</span></span>';
  const wsContext = '<div class="files-context">' +
    '<span class="files-context-icon" aria-hidden="true">' + ICON.folder + '</span>' +
    '<div class="files-context-body">' +
      '<div class="files-context-row">' + wsControl + scopeBadge + '</div>' +
      '<div class="files-context-path" title="' + esc(wsPath) + '">' + esc(wsPath) + '</div>' +
    '</div>' +
  '</div>';
  const previewHtml = previewInnerHtml();
  return '<div class="files-layout' + (f.ui.expanded && f.preview ? ' expanded' : '') + '">' +
    '<section class="card files-panel stagger" style="--i:0">' +
      wsContext +
      '<div class="files-toolbar">' +
        '<button class="files-back" id="files-back" title="' + esc(t('files.backUp')) + '" aria-label="' + esc(t('files.backUp')) + '"' + (f.path === '.' ? ' disabled' : '') + '>' + ICON.chevronLeft + '</button>' +
        '<div class="breadcrumbs">' +
          crumbs.map(function (c, i) {
            return (i ? '<span class="crumb-sep">' + ICON.chevronRight + '</span>' : '') +
              '<button class="crumb' + (c.current ? ' current' : '') + (c.root ? ' crumb-root' : '') + '" data-crumb="' + esc(c.path) + '" title="' + esc(c.title || c.path) + '">' +
                (c.root ? ICON.folder : '') + '<span>' + esc(c.label) + '</span></button>';
          }).join('') +
        '</div>' +
      '</div>' +
      listHtml +
    '</section>' +
    '<section class="card preview-panel stagger" style="--i:1">' +
      previewHtml +
    '</section>' +
  '</div>';
}

function bindPreviewActions() {
  const close = document.getElementById('preview-close');
  if (close) close.addEventListener('click', function () {
    previewSession.invalidate();
    state.files.preview = null;
    state.files.ui.expanded = false;
    renderCurrentView();
  });
  const pcopy = document.getElementById('preview-copy');
  if (pcopy) pcopy.addEventListener('click', function () {
    const p = state.files.preview;
    if (p && typeof p.content === 'string') copyText(p.content, pcopy);
  });
  const wrap = document.getElementById('preview-wrap');
  if (wrap) wrap.addEventListener('click', function () {
    state.files.ui.wrap = !state.files.ui.wrap;
    refreshPreviewPanel({ keepScroll: true, resetLeft: true });
  });
  const expand = document.getElementById('preview-expand');
  if (expand) expand.addEventListener('click', togglePreviewExpanded);
  const more = document.getElementById('preview-more');
  if (more) more.addEventListener('click', function () { loadPreviewPages(READ_CHUNK_PAGES); });
  const loadAll = document.getElementById('preview-loadall');
  if (loadAll) loadAll.addEventListener('click', function () { loadPreviewPages(Infinity); });
  const retryMore = document.getElementById('preview-moreretry');
  if (retryMore) retryMore.addEventListener('click', function () { loadPreviewPages(READ_CHUNK_PAGES); });
  const retryPreview = document.getElementById('preview-retry');
  if (retryPreview) retryPreview.addEventListener('click', function () {
    const p = state.files.preview;
    if (p && p.path) openFile(p.path);
  });
}

function bindFiles() {
  const back = document.getElementById('files-back');
  if (back) back.addEventListener('click', function () { openDir(parentPath(state.files.path)); });
  app.querySelectorAll('.crumb').forEach(function (c) {
    c.addEventListener('click', function () { openDir(c.getAttribute('data-crumb')); });
  });
  app.querySelectorAll('.file-row').forEach(function (row) {
    row.addEventListener('click', function () {
      if (row.hasAttribute('data-dir')) openDir(row.getAttribute('data-dir'));
      else openFile(row.getAttribute('data-file'));
    });
  });
  const retry = document.getElementById('files-retry');
  if (retry) retry.addEventListener('click', function () { openDir(state.files.path); });
  const wsSelect = document.getElementById('files-workspace-select');
  if (wsSelect) wsSelect.addEventListener('change', function () { openWorkspaceFiles(wsSelect.value); });
  bindPreviewActions();
}

function refreshPreviewPanel(opts) {
  opts = opts || {};
  const panel = app.querySelector('.preview-panel');
  const p = state.files.preview;
  if (!panel || !p) return;
  const oldBody = panel.querySelector('.preview-body');
  const top = opts.keepScroll && oldBody ? oldBody.scrollTop : 0;
  const left = opts.keepScroll && oldBody && !opts.resetLeft ? oldBody.scrollLeft : 0;
  panel.innerHTML = previewInnerHtml();
  bindPreviewActions();
  const body = panel.querySelector('.preview-body');
  if (body && opts.keepScroll) {
    body.scrollTop = top;
    body.scrollLeft = left;
  }
}

function togglePreviewExpanded() {
  const p = state.files.preview;
  if (!p || p.loading || p.error) return;
  state.files.ui.expanded = !state.files.ui.expanded;
  const layout = app.querySelector('.files-layout');
  if (layout) layout.classList.toggle('expanded', state.files.ui.expanded);
  refreshPreviewPanel({ keepScroll: true });
  const btn = document.getElementById('preview-expand');
  if (btn) btn.focus({ preventScroll: true });
}

document.addEventListener('keydown', function (e) {
  if (e.key !== 'Escape') return;
  if (state.view !== 'files' || !state.files.ui.expanded || !state.files.preview) return;
  togglePreviewExpanded();
});

async function openDir(path) {
  const f = state.files;
  previewSession.invalidate();
  f.path = path;
  f.loading = true;
  f.error = null;
  f.entries = [];
  f.preview = null;
  f.loaded = true;
  f.ui.expanded = false;
  if (state.view === 'files') renderCurrentView();
  try {
    const data = await callTool('list_directory', { path: path });
    f.entries = data && Array.isArray(data.entries) ? data.entries : [];
  } catch (e) {
    f.error = e.message || t('files.readDirFailed');
  }
  f.loading = false;
  if (state.view === 'files' && state.session && state.session.authenticated) renderCurrentView();
}

async function openFile(path) {
  const f = state.files;
  f.ui.expanded = false;
  f.preview = { path: path, loading: true };
  if (state.view === 'files') renderCurrentView();
  const preview = await previewSession.open(path);
  if (!preview) return;
  if (!state.session || !state.session.authenticated) { f.preview = null; return; }
  f.preview = preview;
  if (state.view === 'files') renderCurrentView();
}

async function loadPreviewPages(maxPages) {
  const p = state.files.preview;
  if (!p || p.loading || p.loadingMore || !p.hasMore) return;
  const job = previewSession.loadPages(p, maxPages, updatePreviewProgress);
  refreshPreviewPanel({ keepScroll: true });
  await job;
  if (state.files.preview === p) refreshPreviewPanel({ keepScroll: true });
}

function toolCategory(name) {
  if (/process|session|interact|kill/.test(name)) return 'exec';
  if (/write|edit|move|create_directory/.test(name)) return 'write';
  if (/search/.test(name)) return 'search';
  return '';
}

function toolIcon(name) {
  if (/search/.test(name)) return ICON.search;
  if (/process|session|interact|kill/.test(name)) return ICON.terminal;
  if (/device|profile|server_info/.test(name)) return ICON.monitor;
  if (/directory|file/.test(name)) return ICON.file;
  return ICON.tool;
}

function filteredTools() {
  const q = state.toolQuery.trim().toLowerCase();
  if (!q) return state.tools;
  const loc = currentLocale();
  return state.tools.filter(function (t) {
    const name = String(t.name || '');
    const localized = toolTitle(name, loc, '') + ' ' + toolDescription(name, loc, '');
    return name.toLowerCase().indexOf(q) >= 0 || String(t.description || '').toLowerCase().indexOf(q) >= 0 ||
      localized.toLowerCase().indexOf(q) >= 0;
  });
}

function toolsGridHtml(list) {
  if (!list.length) return '<div class="empty" style="grid-column:1/-1">' + ICON.search + '<div><div style="font-weight:700;color:var(--ink);margin-bottom:3px">' + esc(t('tools.noMatchTitle')) + '</div><div style="font-size:12px">' + esc(t('tools.noMatchHint')) + '</div></div></div>';
  const loc = currentLocale();
  return list.map(function (t, i) {
    const name = t.name || '';
    const cat = toolCategory(name);
    const required = (t.inputSchema && Array.isArray(t.inputSchema.required)) ? t.inputSchema.required : [];
    const desc = toolDescription(name, loc, t.description || '');
    const localTitle = toolTitle(name, loc, '');
    return '<article class="card hover tool-card stagger" style="--i:' + Math.min(i, 12) + '">' +
      '<div class="tool-top"><span class="tool-icon ' + cat + '">' + toolIcon(name) + '</span><span class="tool-name" title="' + esc(localTitle || name) + '">' + esc(name) + '</span></div>' +
      '<p class="tool-desc" title="' + esc(t.description || '') + '">' + esc(desc) + '</p>' +
      (required.length ? '<div class="tool-args">' + required.map(function (a) { return '<span class="tool-arg">' + esc(a) + '</span>'; }).join('') + '</div>' : '') +
    '</article>';
  }).join('');
}

function renderTools() {
  const loading = state.loading.tools && !state.tools.length;
  const err = state.errors.tools;
  const list = filteredTools();
  let content = '';
  if (loading) {
    content = '<div class="tools-grid">' + [0, 1, 2, 3, 4, 5].map(function () { return '<div class="card" style="padding:16px"><div class="skeleton" style="width:40%;height:14px;margin-bottom:12px"></div><div class="skeleton" style="height:10px;margin-bottom:7px"></div><div class="skeleton" style="width:72%;height:10px"></div></div>'; }).join('') + '</div>';
  } else if (err && !state.tools.length) {
    content = errorBox(err);
  } else {
    content = '<div class="tools-grid" id="tools-grid">' + toolsGridHtml(list) + '</div>';
  }
  return `
  <div class="tools-toolbar stagger" style="--i:0">
    <div class="search-box">${ICON.search}<input id="tool-search" class="search-input" type="search" placeholder="${esc(t('tools.searchPlaceholder'))}" value="${esc(state.toolQuery)}" autocomplete="off" spellcheck="false"></div>
    <span class="chip" id="tool-count">${loading ? '…' : list.length + ' / ' + state.tools.length + ' ' + t('tools.countUnit')}</span>
  </div>
  ${content}`;
}

function bindTools() {
  const inp = document.getElementById('tool-search');
  if (!inp) return;
  inp.addEventListener('input', function () {
    state.toolQuery = inp.value;
    const grid = document.getElementById('tools-grid');
    const list = filteredTools();
    if (grid) {
      grid.innerHTML = toolsGridHtml(list);
      grid.querySelectorAll('.stagger').forEach(function (el) { el.style.animation = 'none'; });
    }
    const count = document.getElementById('tool-count');
    if (count) count.textContent = list.length + ' / ' + state.tools.length + ' ' + t('tools.countUnit');
  });
}

function renderAccount() {
  const acc = (state.session && state.session.account) || {};
  const display = acc.displayName || acc.username || 'Member';
  const scopes = String((state.session && state.session.scope) || '').split(' ').filter(Boolean);
  const expires = toDate(state.session && state.session.expiresAt);
  const mins = expires ? Math.max(0, Math.round((expires.getTime() - Date.now()) / 60000)) : null;
  return `
  <div class="account-grid">
    <section class="card profile-card stagger" style="--i:0">
      <div class="profile-banner"></div>
      <div class="profile-body">
        ${avatarHtml(acc, 'profile-avatar')}
        <div class="profile-name">${esc(display)}</div>
        <div class="profile-email">${esc(acc.email || acc.username || '')}</div>
        <div class="profile-fields">
          <div class="field-row"><span class="field-label">${t('account.username')}</span><span class="field-value">${esc(acc.username || '—')}</span></div>
          <div class="field-row"><span class="field-label">${t('account.email')}</span><span class="field-value">${esc(acc.email || '—')}</span></div>
          <div class="field-row"><span class="field-label">Subject</span><span class="field-value"><span class="mono">${esc(shortId(acc.sub))}</span><button class="copy-btn" data-copy="${esc(acc.sub || '')}">${ICON.copy}</button></span></div>
          <div class="field-row"><span class="field-label">${t('account.loginMethod')}</span><span class="field-value"><span class="chip">${ICON.shield}<span>Google · GitHub · Linux.do · Telegram</span></span></span></div>
        </div>
      </div>
    </section>
    <section class="card session-card stagger" style="--i:1">
      <div class="session-head">${ICON.link}<span>${t('account.connectionInfo')}</span></div>
      <div class="endpoint-row"><span class="k">Issuer</span><span class="v"><code>${esc(state.session.issuer)}</code><button class="copy-btn" data-copy="${esc(state.session.issuer)}">${ICON.copy}</button></span></div>
      <div class="endpoint-row"><span class="k">${t('account.mcpEndpoint')}</span><span class="v"><code>${esc(state.session.mcpUrl)}</code><button class="copy-btn" data-copy="${esc(state.session.mcpUrl)}">${ICON.copy}</button></span></div>
      <div class="endpoint-row"><span class="k">Client ID</span><span class="v"><code>${esc(shortId(state.session.clientId))}</code><button class="copy-btn" data-copy="${esc(state.session.clientId || '')}">${ICON.copy}</button></span></div>
      <div class="endpoint-row"><span class="k">${t('account.accessToken')}</span><span class="v"><span class="badge badge-green">${mins == null ? t('account.tokenValid') : t('account.tokenExpiresIn', { mins: mins })}</span></span></div>
      <div class="scope-list">${scopes.map(function (s) { return '<span class="chip mono" style="font-size:10.5px">' + esc(s) + '</span>'; }).join('')}</div>
      <div class="version-panel">
        <div class="version-panel-main">
          <div class="version-panel-top">
            <span class="version-panel-title">${t('account.frontendVersion')}</span>
            <span class="mono version-panel-ver js-frontend-version">—</span>
            <span class="badge badge-green" id="account-version-state">${t('version.upToDate')}</span>
            <span class="badge badge-accent" id="account-channel-badge" hidden>${t('version.channel.canary')}</span>
          </div>
          <div class="version-panel-build mono"><span>build</span><span class="js-frontend-build"></span><button class="copy-btn" type="button" data-version-copy title="${esc(t('account.copyVersionTitle'))}">${ICON.copy}</button></div>
        </div>
        <div class="version-panel-actions">
          <button class="btn-secondary version-panel-btn version-panel-log-btn" type="button" data-open-changelog>${t('account.changelogShort')}</button>
          <button class="btn-secondary version-panel-btn" id="check-version-btn" type="button">${ICON.refresh}<span>${t('version.checkUpdate')}</span></button>
        </div>
      </div>
      <p class="token-note">${ICON.lock} ${t('account.tokenNote')}</p>
      <div class="account-actions">
        <a class="btn-secondary" href="/api/login">${ICON.refresh}<span>${t('account.relogin')}</span></a>
        <button class="btn-danger" id="logout-btn">${ICON.logout}<span>${t('account.logout')}</span></button>
      </div>
    </section>
  </div>`;
}

function bindAccount() {
  const btn = document.getElementById('logout-btn');
  if (btn) btn.addEventListener('click', openLogoutModal);
  const verBtn = document.getElementById('check-version-btn');
  if (verBtn) verBtn.addEventListener('click', function () {
    if (frontendHasUpdate()) reloadForFrontend(frontendState.latest);
    else manualCheckVersion();
  });
}

function openLogoutModal() {
  const existing = document.getElementById('modal-backdrop');
  if (existing) existing.remove();
  const wrap = document.createElement('div');
  wrap.className = 'modal-backdrop';
  wrap.id = 'modal-backdrop';
  wrap.innerHTML = `
  <div class="modal" role="dialog" aria-modal="true" aria-labelledby="modal-title">
    <div class="modal-icon">${ICON.logout}</div>
    <h3 class="modal-title" id="modal-title">${t('account.logoutTitle')}</h3>
    <p class="modal-text">${t('account.logoutText')}</p>
    <div class="modal-actions">
      <button class="btn-secondary" id="modal-cancel">${t('common.cancel')}</button>
      <button class="btn-danger" id="modal-confirm">${t('account.logout')}</button>
    </div>
  </div>`;
  document.body.appendChild(wrap);
  function close() { wrap.remove(); }
  wrap.addEventListener('click', function (e) { if (e.target === wrap) close(); });
  wrap.querySelector('#modal-cancel').addEventListener('click', close);
  wrap.querySelector('#modal-confirm').addEventListener('click', async function () {
    try {
      await fetch('/api/logout', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' });
    } catch (e) {}
    close();
    state.session = { authenticated: false };
    stopEvents();
    renderLogin();
    toast(t('account.loggedOutToast'), 'info');
  });
}

async function loadData(isRefresh, silent) {
  state.loading = { devices: true, workspaces: true, tools: true };
  state.errors = {};
  if (!isRefresh) renderCurrentView();
  const tasks = [
    callTool('list_devices').then(function (d) {
      var cache = loadDeviceOsCache();
      var list = d && Array.isArray(d.devices) ? d.devices : [];
      state.devices = list.map(function (item) {
        return applyDeviceOsCache(Object.assign({}, item), cache[item.deviceId]);
      });
    }).catch(function (e) { state.errors.devices = e.message; }).finally(function () { state.loading.devices = false; }),
    callTool('list_workspaces').then(function (d) {
      state.workspaces = d && Array.isArray(d.workspaces) ? d.workspaces : [];
    }).catch(function (e) { state.errors.workspaces = e.message; }).finally(function () { state.loading.workspaces = false; }),
    apiMcp('tools/list', {}).then(function (r) {
      state.tools = r && Array.isArray(r.tools) ? r.tools : [];
    }).catch(function (e) { state.errors.tools = e.message; }).finally(function () { state.loading.tools = false; })
  ];
  await Promise.allSettled(tasks);
  if (!state.session || !state.session.authenticated) return;
  const workspace = syncWorkspaceSelection();
  renderCurrentView(!!isRefresh);
  if (!state.errors.devices) hydrateDeviceOs();
  if (state.view === 'files' && workspace && !state.files.loaded && !state.files.loading) openDir('.');
  if (isRefresh && (state.calls.loaded || state.view === 'calls')) loadCalls(true);
  if (isRefresh && !silent) {
    const err = state.errors.devices || state.errors.workspaces || state.errors.tools;
    if (err) toast(t('common.refreshFailed', { error: err }), 'error');
    else toast(t('common.refreshed'), 'success');
  }
}

function callStateInfo(stateName) {
  const map = {
    succeeded: ['succeeded', 'badge-green'],
    failed: ['failed', 'badge-red'],
    reconciling: ['reconciling', 'badge-amber'],
    unknown: ['unknown', 'badge-amber'],
    queued: ['queued', 'badge-gray'],
    dispatching: ['running', 'badge-amber'],
    dispatched: ['running', 'badge-amber'],
    acknowledged: ['running', 'badge-amber']
  };
  const hit = map[stateName] || ['unknown', 'badge-gray'];
  return { label: t('calls.state.' + hit[0]), cls: hit[1] };
}

function prettyValue(value) {
  if (value == null) return '';
  if (typeof value === 'string') {
    const trimmed = value.trim();
    if (trimmed && (trimmed.charAt(0) === '{' || trimmed.charAt(0) === '[')) {
      try { return JSON.stringify(JSON.parse(trimmed), null, 2); } catch (e) {}
    }
    return value;
  }
  try { return JSON.stringify(value, null, 2); } catch (e) { return String(value); }
}

async function loadCalls(force) {
  const calls = state.calls;
  if (calls.loading) return;
  if (calls.loaded && !force) return;
  calls.loading = true;
  calls.error = null;
  if (state.view === 'calls') renderCurrentView(true);
  try {
    const res = await fetch('/api/me/calls?limit=40', { credentials: 'same-origin', cache: 'no-store' });
    const payload = await res.json().catch(function () { return null; });
    if (!res.ok || !payload || !payload.ok) {
      throw new Error((payload && (payload.message || payload.error)) || ('HTTP ' + res.status));
    }
    const data = payload.data || {};
    calls.items = Array.isArray(data.calls) ? data.calls : [];
    calls.hasMore = !!data.hasMore;
    calls.nextCursor = data.nextCursor || null;
    calls.loaded = true;
    if (calls.selectedId && !calls.items.some(function (x) { return x.call_id === calls.selectedId; })) {
      calls.selectedId = null; calls.detail = null; calls.detailError = null;
    }
  } catch (e) {
    calls.error = t('calls.loadFailed', { error: e.message || '' });
  } finally {
    calls.loading = false;
    if (state.view === 'calls' && state.session && state.session.authenticated) renderCurrentView(true);
  }
}

async function loadMoreCalls() {
  const calls = state.calls;
  if (calls.loading || !calls.hasMore || !calls.nextCursor) return;
  calls.loading = true;
  try {
    const res = await fetch('/api/me/calls?limit=40&after=' + encodeURIComponent(calls.nextCursor), { credentials: 'same-origin', cache: 'no-store' });
    const payload = await res.json().catch(function () { return null; });
    if (!res.ok || !payload || !payload.ok) throw new Error((payload && (payload.message || payload.error)) || ('HTTP ' + res.status));
    const data = payload.data || {};
    const next = Array.isArray(data.calls) ? data.calls : [];
    const seen = {};
    calls.items.forEach(function (x) { seen[x.call_id] = true; });
    calls.items = calls.items.concat(next.filter(function (x) { return !seen[x.call_id]; }));
    calls.hasMore = !!data.hasMore;
    calls.nextCursor = data.nextCursor || null;
  } catch (e) {
    calls.error = t('calls.loadFailed', { error: e.message || '' });
  } finally {
    calls.loading = false;
    if (state.view === 'calls') renderCurrentView(true);
  }
}

async function loadCallDetail(callId) {
  const calls = state.calls;
  if (!callId) return;
  if (calls.selectedId === callId) {
    calls.selectedId = null; calls.detail = null; calls.detailError = null;
    renderCurrentView(true);
    return;
  }
  calls.selectedId = callId;
  calls.detail = null;
  calls.detailError = null;
  calls.detailLoading = true;
  renderCurrentView(true);
  try {
    const res = await fetch('/api/me/calls/' + encodeURIComponent(callId), { credentials: 'same-origin', cache: 'no-store' });
    const payload = await res.json().catch(function () { return null; });
    if (!res.ok || !payload || !payload.ok) throw new Error((payload && (payload.message || payload.error)) || ('HTTP ' + res.status));
    if (state.calls.selectedId === callId) state.calls.detail = (payload.data && payload.data.call) || null;
  } catch (e) {
    if (state.calls.selectedId === callId) state.calls.detailError = t('calls.detailFailed');
  } finally {
    if (state.calls.selectedId === callId) state.calls.detailLoading = false;
    if (state.view === 'calls') renderCurrentView(true);
  }
}

function renderCallDetail(item) {
  const calls = state.calls;
  if (calls.detailLoading) return '<div class="call-detail"><div class="call-detail-note">' + esc(t('common.loading')) + '</div></div>';
  if (calls.detailError) return '<div class="call-detail"><div class="call-detail-note">' + esc(calls.detailError) + '</div></div>';
  const d = calls.detail;
  if (!d || d.call_id !== item.call_id) return '<div class="call-detail"><div class="call-detail-note">' + esc(t('common.loading')) + '</div></div>';
  const args = prettyValue(d.argumentsPreview || '');
  const resultText = d.result != null ? prettyValue(d.result) : '';
  const events = Array.isArray(d.events) ? d.events : [];
  const eventsHtml = events.length ? events.map(function (ev) {
    return '<div class="call-event"><span class="call-event-seq mono">#' + esc(ev.seq) + '</span><span class="call-event-type mono">' + esc(ev.type || '') + '</span><span class="call-event-time">' + esc(formatDate(ev.serverTime)) + '</span></div>';
  }).join('') : '';
  const copyBtn = '<button class="copy-btn" type="button" data-copy="' + esc(d.call_id || '') + '" title="' + esc(t('common.copy')) + '" aria-label="' + esc(t('common.copy')) + '">' + ICON.copy + '</button>';
  return '<div class="call-detail">' +
    '<div class="call-detail-grid">' +
      '<div class="call-kv"><span class="call-k">' + esc(t('calls.callId')) + '</span><span class="call-v mono">' + esc(d.call_id || '—') + copyBtn + '</span></div>' +
      (d.workspaceId ? '<div class="call-kv"><span class="call-k">' + esc(t('calls.workspace')) + '</span><span class="call-v mono">' + esc(shortId(d.workspaceId)) + '</span></div>' : '') +
      (d.requestId ? '<div class="call-kv"><span class="call-k">Request ID</span><span class="call-v mono">' + esc(shortId(d.requestId)) + '</span></div>' : '') +
    '</div>' +
    '<div class="call-section"><div class="call-section-title">' + esc(t('calls.args')) + '</div><pre class="call-pre mono">' + esc(args || t('calls.noArgs')) + '</pre></div>' +
    '<div class="call-section"><div class="call-section-title">' + esc(t('calls.result')) + '</div><pre class="call-pre mono">' + esc(resultText || t('calls.noResult')) + '</pre></div>' +
    (eventsHtml ? '<div class="call-section"><div class="call-section-title">' + esc(t('calls.events')) + '</div><div class="call-events">' + eventsHtml + '</div></div>' : '') +
  '</div>';
}

function renderCalls() {
  const calls = state.calls;
  const header = '<div class="calls-toolbar stagger" style="--i:0">' +
    '<span class="chip">' + ICON.history + '<span>' + esc(t('calls.countChip', { count: calls.items.length })) + '</span></span>' +
    '<span class="calls-hint">' + esc(t('calls.hint')) + '</span>' +
    '<button class="icon-btn calls-refresh" id="calls-refresh" type="button" title="' + esc(t('common.refresh')) + '" aria-label="' + esc(t('common.refresh')) + '">' + ICON.refresh + '</button>' +
  '</div>';
  if ((calls.loading || !calls.loaded) && !calls.items.length) {
    return header + skeletonCards(3);
  }
  if (calls.error && !calls.items.length) {
    return header + errorBox(calls.error) + '<button class="btn-secondary calls-retry" id="calls-retry" type="button">' + esc(t('common.retry')) + '</button>';
  }
  if (!calls.items.length) {
    return header + emptyState(t('calls.emptyTitle'), t('calls.emptyHint'));
  }
  const loc = currentLocale();
  const rows = calls.items.map(function (item, idx) {
    const info = callStateInfo(item.state);
    const tool = item.tool || '';
    const title = toolTitle(tool, loc, tool || t('calls.unknownTool'));
    const open = calls.selectedId === item.call_id;
    const dur = item.durationMs != null ? Math.round(Number(item.durationMs)) + ' ms' : '';
    const argsPreview = item.argumentsPreview || '';
    return '<article class="card call-card stagger' + (open ? ' open' : '') + '" style="--i:' + Math.min(idx, 10) + '">' +
      '<button class="call-row" type="button" data-call-id="' + esc(item.call_id || '') + '" aria-expanded="' + (open ? 'true' : 'false') + '">' +
        '<span class="badge ' + info.cls + ' call-state">' + esc(info.label) + '</span>' +
        '<span class="call-main"><span class="call-tool">' + esc(title) + '</span><span class="call-tool-name mono">' + esc(tool || '—') + '</span></span>' +
        '<span class="call-meta">' +
          (dur ? '<span class="call-dur mono">' + esc(dur) + '</span>' : '') +
          '<span class="call-time">' + esc(formatRelative(item.createdAt || item.updatedAt)) + '</span>' +
          '<span class="call-chev">' + ICON.chevronRight + '</span>' +
        '</span>' +
      '</button>' +
      (argsPreview ? '<div class="call-args-line mono" title="' + esc(argsPreview) + '">' + esc(argsPreview) + '</div>' : '') +
      (open ? renderCallDetail(item) : '') +
    '</article>';
  }).join('');
  return header + '<div class="call-list">' + rows + '</div>' +
    (calls.error ? '<div class="calls-inline-error">' + esc(calls.error) + '</div>' : '') +
    (calls.hasMore ? '<button class="btn-secondary calls-more" id="calls-more" type="button">' + esc(t('preview.loadMore')) + '</button>' : '');
}

function bindCalls() {
  const refresh = document.getElementById('calls-refresh');
  if (refresh) refresh.addEventListener('click', function () { loadCalls(true); });
  const retry = document.getElementById('calls-retry');
  if (retry) retry.addEventListener('click', function () { loadCalls(true); });
  const more = document.getElementById('calls-more');
  if (more) more.addEventListener('click', function () { loadMoreCalls(); });
  app.querySelectorAll('.call-row').forEach(function (row) {
    row.addEventListener('click', function () { loadCallDetail(row.getAttribute('data-call-id') || ''); });
  });
}

async function refreshAll() {
  if (state.loading.devices && state.loading.workspaces && state.loading.tools) return;
  const btn = document.getElementById('refresh-btn');
  if (btn) btn.classList.add('spinning');
  await loadData(true);
  if (btn) btn.classList.remove('spinning');
}

app.addEventListener('click', function (e) {
  const langEl = e.target.closest('[data-lang]');
  if (langEl) {
    e.preventDefault();
    applyLocale(langEl.getAttribute('data-lang'));
    return;
  }
  const toggleEl = e.target.closest('[data-lang-menu-toggle]');
  if (toggleEl) {
    e.preventDefault();
    e.stopPropagation();
    const menuId = toggleEl.getAttribute('data-lang-menu-toggle');
    const menu = document.getElementById(menuId);
    if (!menu) return;
    const open = menu.hidden;
    closeLangMenusExcept(menu);
    if (open) renderLangMenuIn(menu);
    menu.hidden = !open;
    toggleEl.setAttribute('aria-expanded', open ? 'true' : 'false');
    return;
  }
  const copyEl = e.target.closest('[data-copy]');
  if (copyEl) {
    e.preventDefault();
    copyText(copyEl.getAttribute('data-copy') || '', copyEl);
    return;
  }
  const openWsEl = e.target.closest('[data-open-workspace]');
  if (openWsEl) {
    e.preventDefault();
    openWorkspaceFiles(openWsEl.getAttribute('data-open-workspace'), true);
    return;
  }
  const clEl = e.target.closest('[data-open-changelog]');
  if (clEl) {
    e.preventDefault();
    openVersionModal();
    return;
  }
  const goEl = e.target.closest('[data-goto]');
  if (goEl) {
    switchView(goEl.getAttribute('data-goto'));
  }
});

document.addEventListener('click', function (e) {
  if (e.target.closest('.lang-menu') || e.target.closest('[data-lang-menu-toggle]')) return;
  closeLangMenu();
});

document.addEventListener('keydown', function (e) {
  if (e.key === 'Escape') {
    closeLangMenu();
    const modal = document.getElementById('modal-backdrop');
    if (modal) modal.remove();
  }
});

window.addEventListener('resize', updateNavIndicator);
window.addEventListener('focus', function () { silentRefresh(); checkFrontendVersion(false); });
document.addEventListener('visibilitychange', function () {
  if (document.visibilityState === 'visible') { silentRefresh(); checkFrontendVersion(false); }
  else if (frontendHasUpdate()) reloadForFrontend(frontendState.latest);
});

async function boot() {
  document.documentElement.lang = currentLocale();
  const params = new URLSearchParams(location.search);
  const welcome = params.get('welcome');
  const loginError = params.get('login_error');
  const langParam = params.get('lang');
  const langMatched = langParam ? matchLocaleTag(langParam) : '';
  if (langMatched) {
    i18n.setLocale(langMatched);
    document.documentElement.lang = currentLocale();
    try { window.localStorage.setItem('meadeo_locale', currentLocale()); } catch (e) {}
    fetch('/api/locale', { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ locale: currentLocale() }) }).catch(function () {});
  }
  if (welcome || loginError || langParam || params.has('_v')) history.replaceState({}, '', '/');
  try {
    const res = await fetch('/api/session');
    state.session = await res.json();
  } catch (e) {
    state.session = { authenticated: false };
  }
  applyCanaryStatus(state.session && state.session.canary);
  applyFrontendInfo(state.session && state.session.frontend);
  checkFrontendVersion(true);
  if (state.session && state.session.authenticated) {
    renderShell();
    loadData(false).then(function () { if (state.session && state.session.authenticated) connectEvents(); });
    if (welcome) setTimeout(function () { toast(t('login.success'), 'success'); }, 350);
  } else {
    renderLogin();
    if (loginError) setTimeout(function () { toast(t('login.failed', { message: loginError }), 'error'); }, 350);
  }
}

boot();
