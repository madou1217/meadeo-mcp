// Pure file-preview state and paging logic for Meadeo Remote.
// Kept free of DOM/browser globals so tests/client-preview.test.mjs can exercise it directly.

export const READ_PAGE = 8192;
export const READ_CHUNK_PAGES = 4;
export const READ_ALL_LIMIT = 256 * 1024;

export const PREVIEW_ERRORS = {
  file_too_large: '文件超过 1 MB，无法在线预览（read_file 工具单文件上限）。',
  unsafe_file: '这个文件不支持预览（可能是符号链接或硬链接文件）。',
  permission_denied: '没有读取这个文件的权限。',
  not_found: '文件不存在或已被移除。',
  file_changed: '文件在读取过程中发生了变化，请重试。',
  invalid_utf8: '文件编码不是有效的 UTF-8，暂不支持预览。',
  not_text: '这不是文本文件，暂不支持预览。',
  workspace_boundary: '文件不在当前授权工作区内。',
  execution_lease_expired: '设备连接已过期，请稍后重试。',
  preview_file_changed: '文件内容在加载过程中发生变化，请重新打开文件'
};

export const PREVIEW_ERRORS_EN = {
  file_too_large: 'File exceeds 1 MB and cannot be previewed online (read_file limit).',
  unsafe_file: 'This file cannot be previewed (it may be a symlink or hard link).',
  permission_denied: 'You do not have permission to read this file.',
  not_found: 'The file does not exist or has been removed.',
  file_changed: 'The file changed while it was being read. Please try again.',
  invalid_utf8: 'The file is not valid UTF-8 and cannot be previewed.',
  not_text: 'This is not a text file and cannot be previewed.',
  workspace_boundary: 'The file is outside the authorized workspace.',
  execution_lease_expired: 'The device connection expired. Please try again shortly.',
  preview_file_changed: 'The file changed while loading. Please reopen it.'
};

export const PREVIEW_ERRORS_RU = {
  file_too_large: 'Файл больше 1 МБ и не может быть просмотрен онлайн (лимит read_file).',
  unsafe_file: 'Этот файл нельзя просмотреть (возможно, это символическая или жёсткая ссылка).',
  permission_denied: 'Нет прав на чтение этого файла.',
  not_found: 'Файл не существует или был удалён.',
  file_changed: 'Файл изменился во время чтения. Повторите попытку.',
  invalid_utf8: 'Файл не является корректным UTF-8 и не может быть просмотрен.',
  not_text: 'Это не текстовый файл, просмотр не поддерживается.',
  workspace_boundary: 'Файл находится вне авторизованной рабочей области.',
  execution_lease_expired: 'Срок подключения устройства истёк. Повторите попытку чуть позже.',
  preview_file_changed: 'Файл изменился во время загрузки. Откройте его заново.'
};

export const PREVIEW_ERRORS_KK = {
  file_too_large: 'Файл 1 МБ-тан үлкен, онлайн қарау мүмкін емес (read_file шегі).',
  unsafe_file: 'Бұл файлды қарауға болмайды (символдық немесе қатты сілтеме болуы мүмкін).',
  permission_denied: 'Бұл файлды оқуға рұқсат жоқ.',
  not_found: 'Файл жоқ немесе жойылған.',
  file_changed: 'Файл оқу кезінде өзгерді. Қайталап көріңіз.',
  invalid_utf8: 'Файл жарамды UTF-8 емес, қарауға болмайды.',
  not_text: 'Бұл мәтіндік файл емес, қарау қолдау көрсетілмейді.',
  workspace_boundary: 'Файл рұқсат етілген жұмыс кеңістігінен тыс орналасқан.',
  execution_lease_expired: 'Құрылғы байланысының мерзімі бітті. Сәл кейінірек қайталаңыз.',
  preview_file_changed: 'Файл жүктелу кезінде өзгерді. Файлды қайта ашыңыз.'
};

function previewDict(locale) {
  const tag = String(locale || 'zh-CN').toLowerCase();
  if (tag.indexOf('en') === 0) return PREVIEW_ERRORS_EN;
  if (tag.indexOf('ru') === 0) return PREVIEW_ERRORS_RU;
  if (tag.indexOf('kk') === 0) return PREVIEW_ERRORS_KK;
  return PREVIEW_ERRORS;
}

const HTML_ESCAPES = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };

export function escapeHtml(value) {
  return String(value == null ? '' : value).replace(/[&<>"']/g, function (ch) { return HTML_ESCAPES[ch]; });
}

export function previewErrorText(err, locale) {
  const dict = previewDict(locale);
  if (err && err.code && dict[err.code]) return dict[err.code];
  if (err && typeof err.message === 'string' && dict[err.message]) return dict[err.message];
  const fallback = dict === PREVIEW_ERRORS_EN ? 'Failed to read file'
    : dict === PREVIEW_ERRORS_RU ? 'Не удалось прочитать файл'
    : dict === PREVIEW_ERRORS_KK ? 'Файлды оқу сәтсіз' : '读取文件失败';
  return (err && (err.message || err.code)) || fallback;
}

function sessionLocale(opts) {
  if (typeof opts.locale === 'function') return opts.locale();
  return opts.locale || 'zh-CN';
}

export function previewFileName(path) {
  return String(path || '').split('/').pop() || String(path || '');
}

export function previewLineCount(text) {
  if (!text) return 0;
  const n = String(text).split('\n').length;
  return text.charAt(text.length - 1) === '\n' ? n - 1 : n;
}

export function previewPercent(loaded, total) {
  const t = Number(total) || 0;
  const l = Number(loaded) || 0;
  if (t <= 0) return 0;
  return Math.min(100, Math.round((l / t) * 1000) / 10);
}

export function previewChunkInfo(preview) {
  const total = Number(preview && preview.size) || 0;
  const loaded = Number(preview && preview.loadedBytes != null ? preview.loadedBytes : (preview && preview.returnedBytes || 0)) || 0;
  const hasMore = !!(preview && preview.hasMore);
  const remain = total > loaded ? total - loaded : 0;
  const chunk = Math.min(remain || READ_PAGE * READ_CHUNK_PAGES, READ_PAGE * READ_CHUNK_PAGES);
  const pct = previewPercent(loaded, total);
  const canLoadAll = hasMore && total > 0 && total <= READ_ALL_LIMIT && remain > chunk;
  return { total: total, loaded: loaded, hasMore: hasMore, remain: remain, chunk: chunk, pct: pct, canLoadAll: canLoadAll };
}

export function renderCodeHtml(text) {
  if (!text) return '';
  const lines = String(text).split('\n');
  if (lines.length > 1 && lines[lines.length - 1] === '') lines.pop();
  const width = Math.max(2, String(lines.length).length) + 2;
  return '<div class="code-lines" style="--ln-w:' + width + 'ch">' + lines.map(function (line, i) {
    const visible = line.charAt(line.length - 1) === '\r' ? line.slice(0, -1) : line;
    return '<div class="code-line"><span class="ln" aria-hidden="true">' + (i + 1) + '</span><span class="lc">' + (visible === '' ? ' ' : escapeHtml(visible)) + '</span></div>';
  }).join('') + '</div>';
}

export function previewFromFirstPage(data, fallbackPath) {
  const preview = Object.assign({ path: (data && data.path) || fallbackPath, loading: false, loadingMore: false, moreError: null }, data || {});
  preview.content = typeof preview.content === 'string' ? preview.content : '';
  const next = Number(preview.nextOffset);
  const returned = Number(preview.returnedBytes);
  preview.loadedBytes = Number.isFinite(next) ? next : (Number.isFinite(returned) ? returned : 0);
  preview.nextOffset = preview.loadedBytes;
  preview.hasMore = !!preview.hasMore;
  return preview;
}

export function createPreviewSession(readPage, options) {
  if (typeof readPage !== 'function') throw new TypeError('readPage must be a function');
  const opts = options || {};
  let seq = 0;
  let current = null;

  async function open(path) {
    const mine = ++seq;
    current = null;
    let preview;
    try {
      const data = await readPage(path, 0, READ_PAGE);
      if (mine !== seq) return null;
      preview = previewFromFirstPage(data, path);
    } catch (e) {
      if (mine !== seq) return null;
      preview = { path: path, loading: false, error: previewErrorText(e, sessionLocale(opts)) };
    }
    current = preview;
    return preview;
  }

  async function loadPages(preview, maxPages, onPage) {
    if (!preview || preview.loading || preview.loadingMore || !preview.hasMore) return preview;
    if (current !== preview) return preview;
    const mine = seq;
    const limit = maxPages == null ? READ_CHUNK_PAGES : maxPages;
    preview.loadingMore = true;
    preview.moreError = null;
    try {
      let pages = 0;
      while (preview.hasMore && pages < limit) {
        if (mine !== seq) {
          preview.loadingMore = false;
          return preview;
        }
        const data = await readPage(preview.path, preview.nextOffset, READ_PAGE);
        if (mine !== seq) {
          preview.loadingMore = false;
          return preview;
        }
        if (!data || Number(data.offset) !== preview.nextOffset) {
          throw new Error('preview_file_changed');
        }
        preview.content += typeof data.content === 'string' ? data.content : '';
        const next = Number(data.nextOffset);
        preview.nextOffset = Number.isFinite(next) ? next : preview.nextOffset + (Number(data.returnedBytes) || 0);
        preview.loadedBytes = preview.nextOffset;
        preview.hasMore = !!data.hasMore;
        if (data.size != null) preview.size = data.size;
        if (data.mode != null) preview.mode = data.mode;
        pages++;
        if (typeof onPage === 'function') onPage(preview);
        if (typeof opts.onPage === 'function') opts.onPage(preview);
      }
    } catch (e) {
      if (mine !== seq) {
        preview.loadingMore = false;
        return preview;
      }
      preview.moreError = previewErrorText(e, sessionLocale(opts));
    }
    preview.loadingMore = false;
    return preview;
  }

  function invalidate() {
    seq++;
    current = null;
  }

  return { open: open, loadPages: loadPages, invalidate: invalidate };
}
