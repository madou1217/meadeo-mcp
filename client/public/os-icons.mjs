// Pure OS / Linux distribution icon selection for Meadeo Remote device and workspace cards.
// Kept free of DOM and browser globals so tests/client-icons.test.mjs can exercise it directly.

export const DISTRO_ALIASES = {
  ubuntu: 'ubuntu',
  debian: 'debian',
  raspbian: 'debian',
  fedora: 'fedora',
  arch: 'arch',
  archlinux: 'arch',
  alpine: 'alpine',
  centos: 'centos',
  'centos-stream': 'centos',
  rhel: 'redhat',
  redhat: 'redhat',
  rocky: 'rocky',
  rockylinux: 'rocky',
  almalinux: 'alma',
  alma: 'alma',
  linuxmint: 'mint',
  mint: 'mint',
  manjaro: 'manjaro',
  'manjaro-arm': 'manjaro',
  gentoo: 'gentoo',
  nixos: 'nixos',
  kali: 'kali',
  pop: 'pop',
  pop_os: 'pop',
  elementary: 'elementary'
};

export const DISTRO_ICON_KEYS = {
  ubuntu: 'osUbuntu',
  debian: 'osDebian',
  fedora: 'osFedora',
  arch: 'osArch',
  alpine: 'osAlpine',
  centos: 'osCentos',
  redhat: 'osRedhat',
  rocky: 'osRocky',
  alma: 'osAlma',
  mint: 'osMint',
  manjaro: 'osManjaro',
  gentoo: 'osGentoo',
  nixos: 'osNixos',
  kali: 'osKali',
  pop: 'osPop',
  elementary: 'osElementary'
};

export function applyDeviceOsCache(device, cached) {
  if (!cached) return device;
  if (typeof cached === 'string') {
    if (!device.os) device.os = cached;
    return device;
  }
  if (!device.os && cached.os) device.os = cached.os;
  if (!device.osVersion && cached.osVersion) device.osVersion = cached.osVersion;
  if (!device.osId && cached.osId) device.osId = cached.osId;
  if (!device.osEnvironment && cached.osEnvironment) device.osEnvironment = cached.osEnvironment;
  return device;
}

export function deviceOsKind(os, osId) {
  const s = String(os || '').toLowerCase();
  if (s) {
    if (s.indexOf('mac') >= 0 || s.indexOf('darwin') >= 0 || s.indexOf('osx') >= 0 || s.indexOf('ios') >= 0) return 'mac';
    if (s.indexOf('win') >= 0) return 'windows';
    if (s.indexOf('linux') >= 0 || s.indexOf('ubuntu') >= 0 || s.indexOf('wsl') >= 0) return 'linux';
    return '';
  }
  const id = String(osId || '').toLowerCase();
  if (!id) return '';
  if (id === 'macos' || id === 'darwin') return 'mac';
  if (id === 'windows') return 'windows';
  if (id === 'linux' || Object.prototype.hasOwnProperty.call(DISTRO_ALIASES, id)) return 'linux';
  return '';
}

export function deviceOsLabel(kind) {
  return { mac: 'macOS', windows: 'Windows', linux: 'Linux' }[kind] || '';
}

export function linuxDistroKey(osId) {
  return DISTRO_ALIASES[String(osId || '').toLowerCase()] || '';
}

export function deviceDistroKey(device) {
  if (!device || deviceOsKind(device.os, device.osId) !== 'linux') return '';
  return linuxDistroKey(device.osId);
}

export function deviceDistroClass(device) {
  const key = deviceDistroKey(device);
  return key ? ' distro-' + key : '';
}

export function deviceOsIconKey(kind, osId) {
  if (kind === 'mac') return 'osMac';
  if (kind === 'windows') return 'osWindows';
  if (kind === 'linux') return DISTRO_ICON_KEYS[linuxDistroKey(osId)] || 'osLinux';
  return 'monitor';
}

export function deviceOsEnvironmentLabel(env) {
  const value = String(env || '').trim();
  if (!value) return '';
  const lowered = value.toLowerCase();
  if (lowered === 'wsl2') return 'WSL2';
  if (lowered === 'wsl1') return 'WSL1';
  if (lowered === 'wsl') return 'WSL';
  return value;
}

export function deviceOsTitle(device) {
  if (!device) return '';
  const kind = deviceOsKind(device.os, device.osId);
  const base = device.osVersion || deviceOsLabel(kind) || '';
  const environment = deviceOsEnvironmentLabel(device.osEnvironment);
  if (base && environment) return base + ' · ' + environment;
  return base || environment;
}

export function deviceOsSub(device) {
  return deviceOsTitle(device) || 'Device';
}

export function deviceIconClass(device) {
  if (!device) return 'device-icon';
  const kind = deviceOsKind(device.os, device.osId);
  return 'device-icon' + (kind ? ' os-' + kind : '') + deviceDistroClass(device);
}

export function deviceOsIconClass(device) {
  if (!device) return 'os-icon';
  const kind = deviceOsKind(device.os, device.osId);
  return 'os-icon' + (kind ? ' os-' + kind : '') + deviceDistroClass(device);
}
