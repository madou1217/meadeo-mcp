import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  DISTRO_ALIASES,
  DISTRO_ICON_KEYS,
  applyDeviceOsCache,
  deviceOsKind,
  deviceOsLabel,
  linuxDistroKey,
  deviceDistroKey,
  deviceDistroClass,
  deviceOsIconKey,
  deviceOsTitle,
  deviceOsSub,
  deviceOsEnvironmentLabel,
  deviceIconClass,
  deviceOsIconClass
} from '../client/public/os-icons.mjs';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const appJs = readFileSync(join(ROOT, 'client/public/app.js'), 'utf8');
const stylesCss = readFileSync(join(ROOT, 'client/public/styles.css'), 'utf8');
const serverJs = readFileSync(join(ROOT, 'client/server.mjs'), 'utf8');

const DISTRO_CASES = [
  ['ubuntu', 'ubuntu', 'osUbuntu'],
  ['debian', 'debian', 'osDebian'],
  ['raspbian', 'debian', 'osDebian'],
  ['fedora', 'fedora', 'osFedora'],
  ['arch', 'arch', 'osArch'],
  ['archlinux', 'arch', 'osArch'],
  ['alpine', 'alpine', 'osAlpine'],
  ['centos', 'centos', 'osCentos'],
  ['centos-stream', 'centos', 'osCentos'],
  ['rhel', 'redhat', 'osRedhat'],
  ['redhat', 'redhat', 'osRedhat'],
  ['rocky', 'rocky', 'osRocky'],
  ['rockylinux', 'rocky', 'osRocky'],
  ['almalinux', 'alma', 'osAlma'],
  ['alma', 'alma', 'osAlma'],
  ['linuxmint', 'mint', 'osMint'],
  ['mint', 'mint', 'osMint'],
  ['manjaro', 'manjaro', 'osManjaro'],
  ['manjaro-arm', 'manjaro', 'osManjaro'],
  ['gentoo', 'gentoo', 'osGentoo'],
  ['nixos', 'nixos', 'osNixos'],
  ['kali', 'kali', 'osKali'],
  ['pop', 'pop', 'osPop'],
  ['pop_os', 'pop', 'osPop'],
  ['elementary', 'elementary', 'osElementary']
];

test('deviceOsKind separates Darwin/macOS from Windows and Linux', () => {
  assert.equal(deviceOsKind('Darwin'), 'mac');
  assert.equal(deviceOsKind('macOS'), 'mac');
  assert.equal(deviceOsKind('Mac OS X'), 'mac');
  assert.equal(deviceOsKind('DARWIN'), 'mac');
  assert.equal(deviceOsKind('Windows'), 'windows');
  assert.equal(deviceOsKind('Windows 11'), 'windows');
  assert.equal(deviceOsKind('Linux'), 'linux');
  assert.equal(deviceOsKind('GNU/Linux'), 'linux');
  assert.equal(deviceOsKind('Ubuntu'), 'linux');
  assert.equal(deviceOsKind('WSL'), 'linux');
  assert.equal(deviceOsKind(''), '');
  assert.equal(deviceOsKind('FreeBSD'), '');
  assert.equal(deviceOsKind(null), '');
});

test('deviceOsKind can infer the family from osId when os is absent', () => {
  assert.equal(deviceOsKind('', 'macos'), 'mac');
  assert.equal(deviceOsKind('', 'windows'), 'windows');
  assert.equal(deviceOsKind('', 'ubuntu'), 'linux');
  assert.equal(deviceOsKind('', 'debian'), 'linux');
  assert.equal(deviceOsKind('', 'linux'), 'linux');
  assert.equal(deviceOsKind('', 'mystery'), '');
  assert.equal(deviceOsKind('', ''), '');
  assert.equal(deviceOsKind('Linux', 'unknown-distro'), 'linux');
});

test('deviceOsLabel maps supported kinds to display names', () => {
  assert.equal(deviceOsLabel('mac'), 'macOS');
  assert.equal(deviceOsLabel('windows'), 'Windows');
  assert.equal(deviceOsLabel('linux'), 'Linux');
  assert.equal(deviceOsLabel(''), '');
  assert.equal(deviceOsLabel('freebsd'), '');
});

test('every supported Linux osId alias maps to its canonical distro and icon', () => {
  for (const [osId, distro, iconKey] of DISTRO_CASES) {
    assert.equal(DISTRO_ALIASES[osId], distro, osId);
    assert.equal(linuxDistroKey(osId), distro, osId);
    assert.equal(linuxDistroKey(osId.toUpperCase()), distro, osId + ' uppercase');
    assert.equal(deviceOsIconKey('linux', osId), iconKey, osId);
    assert.equal(DISTRO_ICON_KEYS[distro], iconKey, distro);
    const device = { os: 'Linux', osId };
    assert.equal(deviceDistroKey(device), distro, osId);
    assert.equal(deviceDistroClass(device), ' distro-' + distro, osId);
    assert.equal(deviceIconClass(device), 'device-icon os-linux distro-' + distro, osId);
    assert.equal(deviceOsIconClass(device), 'os-icon os-linux distro-' + distro, osId);
  }
});

test('unknown or missing Linux distro falls back to the generic Tux icon', () => {
  assert.equal(linuxDistroKey('mystery'), '');
  assert.equal(linuxDistroKey(''), '');
  assert.equal(linuxDistroKey(null), '');
  assert.equal(deviceOsIconKey('linux', 'mystery'), 'osLinux');
  assert.equal(deviceOsIconKey('linux', ''), 'osLinux');
  assert.equal(deviceDistroKey({ os: 'Linux', osId: 'mystery' }), '');
  assert.equal(deviceDistroClass({ os: 'Linux', osId: 'mystery' }), '');
  assert.equal(deviceIconClass({ os: 'Linux', osId: 'mystery' }), 'device-icon os-linux');
  assert.equal(deviceOsIconClass({ os: 'Linux', osId: 'mystery' }), 'os-icon os-linux');
  assert.equal(deviceIconClass({ os: 'Linux' }), 'device-icon os-linux');
});

test('non-Linux devices ignore Linux osId values and select their own icons', () => {
  assert.equal(deviceOsIconKey('mac', 'ubuntu'), 'osMac');
  assert.equal(deviceOsIconKey('windows', 'ubuntu'), 'osWindows');
  assert.equal(deviceOsIconKey('', ''), 'monitor');
  assert.equal(deviceDistroKey({ os: 'Darwin', osId: 'ubuntu' }), '');
  assert.equal(deviceDistroKey({ os: 'Windows', osId: 'ubuntu' }), '');
  assert.equal(deviceIconClass({ os: 'Darwin', osId: 'macos' }), 'device-icon os-mac');
  assert.equal(deviceIconClass({ os: 'Windows', osId: 'windows' }), 'device-icon os-windows');
  assert.equal(deviceOsIconClass({ os: 'Darwin' }), 'os-icon os-mac');
  assert.equal(deviceIconClass(null), 'device-icon');
  assert.equal(deviceOsIconClass(null), 'os-icon');
});

test('OS version strings drive card titles with safe fallbacks', () => {
  assert.equal(deviceOsTitle({ os: 'Linux', osId: 'ubuntu', osVersion: 'Ubuntu 26.04.1 LTS' }), 'Ubuntu 26.04.1 LTS');
  assert.equal(deviceOsSub({ os: 'Linux', osId: 'ubuntu', osVersion: 'Ubuntu 26.04.1 LTS' }), 'Ubuntu 26.04.1 LTS');
  assert.equal(deviceOsTitle({ os: 'Darwin', osId: 'macos', osVersion: 'macOS 27.2.1' }), 'macOS 27.2.1');
  assert.equal(deviceOsTitle({ os: 'Windows', osId: 'windows', osVersion: 'Windows 11 (10.0.26300.10253)' }), 'Windows 11 (10.0.26300.10253)');
  assert.equal(deviceOsTitle({ os: 'Linux', osId: 'ubuntu' }), 'Linux');
  assert.equal(deviceOsSub({ os: 'Darwin' }), 'macOS');
  assert.equal(deviceOsTitle({}), '');
  assert.equal(deviceOsSub({}), 'Device');
  assert.equal(deviceOsTitle(null), '');
});

test('WSL environment is labelled separately from the host OS title', () => {
  assert.equal(deviceOsEnvironmentLabel('wsl2'), 'WSL2');
  assert.equal(deviceOsEnvironmentLabel('WSL2'), 'WSL2');
  assert.equal(deviceOsEnvironmentLabel('wsl1'), 'WSL1');
  assert.equal(deviceOsEnvironmentLabel('wsl'), 'WSL');
  assert.equal(deviceOsEnvironmentLabel(''), '');
  assert.equal(deviceOsEnvironmentLabel(null), '');

  const wsl = {
    os: 'Windows', osId: 'windows', osVersion: 'Windows 11 (10.0.26300.10253)', osEnvironment: 'wsl2'
  };
  assert.equal(deviceOsTitle(wsl), 'Windows 11 (10.0.26300.10253) · WSL2');
  assert.equal(deviceOsSub(wsl), 'Windows 11 (10.0.26300.10253) · WSL2');
  assert.equal(deviceIconClass(wsl), 'device-icon os-windows');
  assert.equal(deviceOsIconKey(deviceOsKind(wsl.os, wsl.osId), 'windows'), 'osWindows');
  assert.equal(deviceOsTitle({ os: 'Windows', osId: 'windows', osEnvironment: 'wsl1' }), 'Windows · WSL1');
  assert.equal(deviceOsTitle({ os: 'Windows', osId: 'windows', osEnvironment: 'wsl2' }), 'Windows · WSL2');
});

test('device OS cache accepts both legacy strings and structured objects', () => {
  const legacy = applyDeviceOsCache({ deviceId: 'a' }, 'Linux');
  assert.equal(legacy.os, 'Linux');
  assert.equal(legacy.osVersion, undefined);

  const legacyKeepsExisting = applyDeviceOsCache({ os: 'Windows' }, 'Linux');
  assert.equal(legacyKeepsExisting.os, 'Windows');

  const structured = applyDeviceOsCache({ deviceId: 'b' }, {
    os: 'Linux', osVersion: 'Ubuntu 26.04.1 LTS', osId: 'ubuntu'
  });
  assert.deepEqual(structured, { deviceId: 'b', os: 'Linux', osVersion: 'Ubuntu 26.04.1 LTS', osId: 'ubuntu' });

  const wslCached = applyDeviceOsCache({ deviceId: 'w' }, {
    os: 'Windows', osVersion: 'Windows 11 (10.0.26300.10253)', osId: 'windows', osEnvironment: 'wsl2'
  });
  assert.deepEqual(wslCached, {
    deviceId: 'w', os: 'Windows', osVersion: 'Windows 11 (10.0.26300.10253)', osId: 'windows', osEnvironment: 'wsl2'
  });
  const wslKeepsFresh = applyDeviceOsCache({ osEnvironment: 'wsl1' }, { osEnvironment: 'wsl2' });
  assert.equal(wslKeepsFresh.osEnvironment, 'wsl1');

  const keepsFresh = applyDeviceOsCache({
    os: 'Linux', osVersion: 'Fresh 1', osId: 'debian'
  }, { os: 'Linux', osVersion: 'Old 1', osId: 'ubuntu' });
  assert.deepEqual(keepsFresh, { os: 'Linux', osVersion: 'Fresh 1', osId: 'debian' });

  const empty = applyDeviceOsCache({ deviceId: 'c' }, null);
  assert.deepEqual(empty, { deviceId: 'c' });

  const partial = applyDeviceOsCache({}, { os: '', osVersion: 'Distro 1', osId: '' });
  assert.equal(partial.os, undefined);
  assert.equal(partial.osVersion, 'Distro 1');
  assert.equal(partial.osId, undefined);
});

test('app.js defines every referenced icon and CSS colors every distro class', () => {
  const expectedIcons = ['monitor', 'osMac', 'osWindows', 'osLinux', ...Object.values(DISTRO_ICON_KEYS)];
  for (const key of expectedIcons) {
    assert.match(appJs, new RegExp('\\b' + key + ":\\s*'<svg"), key + ' missing from app.js ICON');
  }
  for (const [key, iconKey] of Object.entries(DISTRO_ICON_KEYS)) {
    assert.ok(expectedIcons.includes(iconKey), key);
    assert.match(stylesCss, new RegExp('\\.os-icon\\.distro-' + key + '[,{]'), key + ' missing CSS color');
    assert.match(stylesCss, new RegExp('\\.device-icon\\.distro-' + key + '[,{]'), key + ' missing device CSS color');
  }
  assert.match(stylesCss, /\.os-icon\.os-linux\{color:#d97706\}/);
  assert.match(stylesCss, /\.os-icon\.os-mac\{color:#64748b\}/);
  assert.match(stylesCss, /\.os-icon\.os-windows\{color:#3b82f6\}/);
});

test('client wires the icon module, serves it, and avoids duplicate legacy helpers', () => {
  assert.match(appJs, /from '\/os-icons\.mjs';/);
  assert.match(appJs, /deviceIconClass\(d\)/);
  assert.match(appJs, /deviceOsIconClass\(device\)/);
  assert.match(appJs, /deviceOsIconKey\(/);
  assert.match(appJs, /osEnvironment/);
  assert.doesNotMatch(appJs, /function deviceOsKind\(/);
  assert.doesNotMatch(appJs, /function deviceDistroKey\(/);
  assert.match(serverJs, /'\/os-icons\.mjs': \{ file: 'os-icons\.mjs', type: 'text\/javascript; charset=utf-8' \}/);
  assert.match(stylesCss, /\.os-icon\.distro-ubuntu,\.os-icon\.distro-ubuntu\{color:#e95420\}|\.os-icon\.distro-ubuntu\{color:#e95420\}/);
});
