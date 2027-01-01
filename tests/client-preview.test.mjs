import test from 'node:test';
import assert from 'node:assert/strict';

import {
  READ_PAGE,
  READ_CHUNK_PAGES,
  READ_ALL_LIMIT,
  PREVIEW_ERRORS,
  previewErrorText,
  previewFileName,
  previewLineCount,
  previewPercent,
  previewChunkInfo,
  renderCodeHtml,
  previewFromFirstPage,
  createPreviewSession
} from '../client/public/preview-core.mjs';

function pageResult(buffer, path, offset, length) {
  if (offset > buffer.length) throw Object.assign(new Error('offset_out_of_range'), { code: 'offset_out_of_range' });
  if (offset < buffer.length && (buffer[offset] & 0xc0) === 0x80) {
    throw Object.assign(new Error('invalid_character_offset'), { code: 'invalid_character_offset' });
  }
  let end = Math.min(offset + length, buffer.length);
  while (end < buffer.length && (buffer[end] & 0xc0) === 0x80) end -= 1;
  return {
    path: path,
    type: 'file',
    contentType: 'text',
    mode: 0o644,
    size: buffer.length,
    content: buffer.subarray(offset, end).toString('utf8'),
    encoding: 'utf-8',
    offset: offset,
    nextOffset: end,
    returnedBytes: end - offset,
    hasMore: end < buffer.length
  };
}

function makeReader(files, hooks) {
  const calls = [];
  async function readPage(path, offset, length) {
    const call = { path: path, offset: offset, length: length };
    calls.push(call);
    if (hooks && hooks.onCall) await hooks.onCall(call, calls.length);
    if (hooks && hooks.result) {
      const custom = hooks.result(call, calls.length);
      if (custom !== undefined) return custom;
    }
    return pageResult(files[path], path, offset, length);
  }
  return { readPage: readPage, calls: calls };
}

test('paging limits follow the read_file window contract', () => {
  assert.equal(READ_PAGE, 8192);
  assert.equal(READ_CHUNK_PAGES, 4);
  assert.equal(READ_ALL_LIMIT, 256 * 1024);
});

test('every known preview error code maps to a readable message', () => {
  for (const code of Object.keys(PREVIEW_ERRORS)) {
    assert.equal(previewErrorText({ code: code }), PREVIEW_ERRORS[code]);
    assert.equal(previewErrorText(new Error(code)), PREVIEW_ERRORS[code]);
  }
  assert.equal(previewErrorText(new Error('boom')), 'boom');
  assert.equal(previewErrorText({ code: 'unknown_code' }), 'unknown_code');
  assert.equal(previewErrorText(null), '读取文件失败');
  assert.equal(previewFileName('.test-artifacts/preview/workspace-sync.ts'), 'workspace-sync.ts');
});

test('line counting and code rendering handle blank lines, trailing newlines and HTML escaping', () => {
  assert.equal(previewLineCount(''), 0);
  assert.equal(previewLineCount('\n'), 1);
  assert.equal(previewLineCount('a'), 1);
  assert.equal(previewLineCount('a\n'), 1);
  assert.equal(previewLineCount('a\nb\n'), 2);
  assert.equal(previewLineCount('a\nb'), 2);

  const html = renderCodeHtml('<script>x&y</script>\n\n中文');
  assert.match(html, /--ln-w:4ch/);
  assert.ok(html.includes('&lt;script&gt;x&amp;y&lt;/script&gt;'));
  assert.ok(!html.includes('<script>'));
  assert.equal((html.match(/class="code-line"/g) || []).length, 3);
  assert.ok(html.includes('<span class="ln" aria-hidden="true">2</span><span class="lc"> </span>'));
  assert.ok(html.includes('中文'));

  const withTrailingNewline = renderCodeHtml('one\n');
  assert.equal((withTrailingNewline.match(/class="code-line"/g) || []).length, 1);
  assert.ok(withTrailingNewline.includes('<span class="ln" aria-hidden="true">1</span><span class="lc">one</span>'));

  const hundredLines = Array.from({ length: 100 }, function (_, i) { return 'line-' + i; }).join('\n');
  assert.match(renderCodeHtml(hundredLines), /--ln-w:5ch/);
  assert.equal(renderCodeHtml(''), '');

  const crlf = renderCodeHtml('one\r\ntwo\r\n');
  assert.equal((crlf.match(/class="code-line"/g) || []).length, 2);
  assert.ok(crlf.includes('<span class="lc">one</span>'));
  assert.ok(crlf.includes('<span class="lc">two</span>'));
  assert.ok(!crlf.includes('\r'));
});

test('chunk info offers 32 KB batches and load-all only up to 256 KB', () => {
  const small = previewChunkInfo({ size: 102400, loadedBytes: 8192, hasMore: true });
  assert.equal(small.chunk, 32768);
  assert.equal(small.canLoadAll, true);
  assert.equal(small.pct, 8);

  const nearEnd = previewChunkInfo({ size: 9000, loadedBytes: 8192, hasMore: true });
  assert.equal(nearEnd.chunk, 808);
  assert.equal(nearEnd.canLoadAll, false);

  const big = previewChunkInfo({ size: 600 * 1024, loadedBytes: 8192, hasMore: true });
  assert.equal(big.chunk, 32768);
  assert.equal(big.canLoadAll, false);

  const atLimit = previewChunkInfo({ size: READ_ALL_LIMIT, loadedBytes: READ_PAGE, hasMore: true });
  assert.equal(atLimit.canLoadAll, true);
  const overLimit = previewChunkInfo({ size: READ_ALL_LIMIT + 1, loadedBytes: READ_PAGE, hasMore: true });
  assert.equal(overLimit.canLoadAll, false);

  const complete = previewChunkInfo({ size: READ_PAGE, loadedBytes: READ_PAGE, hasMore: false });
  assert.equal(complete.hasMore, false);
  assert.equal(complete.canLoadAll, false);
  assert.equal(complete.pct, 100);

  assert.equal(previewPercent(1, 0), 0);
  assert.equal(previewPercent(512, 1024), 50);
  assert.equal(previewPercent(READ_PAGE, 102400), 8);
});

test('previewFromFirstPage normalizes fallback path, content and byte offsets', () => {
  const preview = previewFromFirstPage({
    contentType: 'text',
    size: 10,
    returnedBytes: 4,
    content: null,
    hasMore: 1
  }, 'dir/x.txt');
  assert.equal(preview.path, 'dir/x.txt');
  assert.equal(preview.content, '');
  assert.equal(preview.loadedBytes, 4);
  assert.equal(preview.nextOffset, 4);
  assert.equal(preview.hasMore, true);
  assert.equal(preview.loadingMore, false);
  assert.equal(preview.moreError, null);
});

test('small files open fully without extra page requests', async () => {
  const text = 'hello\n世界\n';
  const reader = makeReader({ 'a.txt': Buffer.from(text, 'utf8') });
  const session = createPreviewSession(reader.readPage);
  const preview = await session.open('a.txt');
  assert.equal(preview.error, undefined);
  assert.equal(preview.content, text);
  assert.equal(preview.size, Buffer.byteLength(text));
  assert.equal(preview.loadedBytes, Buffer.byteLength(text));
  assert.equal(preview.hasMore, false);
  assert.equal(reader.calls.length, 1);
  assert.deepEqual(reader.calls[0], { path: 'a.txt', offset: 0, length: READ_PAGE });

  await session.loadPages(preview, READ_CHUNK_PAGES);
  assert.equal(reader.calls.length, 1);
});

test('large multibyte files page on UTF-8 boundaries and load-all reproduces the file exactly', async () => {
  const text = 'A'.repeat(8190) + '中' + '文测试'.repeat(6000);
  const buffer = Buffer.from(text, 'utf8');
  assert.ok(buffer.length > READ_CHUNK_PAGES * READ_PAGE);
  assert.ok(buffer.length < READ_ALL_LIMIT);
  const reader = makeReader({ 'notes.md': buffer });
  const session = createPreviewSession(reader.readPage);
  const preview = await session.open('notes.md');

  assert.equal(preview.size, buffer.length);
  assert.equal(preview.nextOffset, 8190);
  assert.equal(preview.loadedBytes, 8190);
  assert.equal(preview.returnedBytes, 8190);
  assert.equal(preview.content, 'A'.repeat(8190));
  assert.equal(preview.hasMore, true);
  assert.equal(preview.encoding, 'utf-8');
  assert.equal(preview.mode, 0o644);
  assert.equal(previewChunkInfo(preview).canLoadAll, true);

  const progress = [];
  await session.loadPages(preview, READ_CHUNK_PAGES, function (p) { progress.push(p.loadedBytes); });
  assert.equal(reader.calls.length, 1 + READ_CHUNK_PAGES);
  assert.equal(progress.length, READ_CHUNK_PAGES);
  for (let i = 1; i < reader.calls.length; i++) {
    assert.equal(reader.calls[i].path, 'notes.md');
    assert.equal(reader.calls[i].length, READ_PAGE);
    const previousPage = pageResult(buffer, 'notes.md', reader.calls[i - 1].offset, reader.calls[i - 1].length);
    assert.equal(reader.calls[i].offset, previousPage.nextOffset);
  }
  assert.ok(preview.loadedBytes > READ_CHUNK_PAGES * READ_PAGE);
  assert.equal(preview.content, buffer.subarray(0, preview.loadedBytes).toString('utf8'));
  assert.equal(preview.hasMore, true);
  assert.equal(preview.loadingMore, false);
  assert.equal(preview.moreError, null);

  await session.loadPages(preview, Infinity);
  assert.equal(preview.content, text);
  assert.equal(preview.loadedBytes, buffer.length);
  assert.equal(preview.hasMore, false);
  assert.equal(preview.nextOffset, buffer.length);
  assert.equal(reader.calls.every(function (call) { return call.length === READ_PAGE; }), true);
  const offsets = reader.calls.map(function (call) { return call.offset; });
  assert.equal(new Set(offsets).size, offsets.length);
  assert.equal(offsets[0], 0);
  assert.equal(offsets.includes(8190), true);
  assert.equal(offsets[offsets.length - 1] < buffer.length, true);

  const callsAfterComplete = reader.calls.length;
  await session.loadPages(preview, READ_CHUNK_PAGES);
  assert.equal(reader.calls.length, callsAfterComplete);
});

test('large files over 256 KB only page 32 KB per request and never offer load-all', async () => {
  const text = 'x'.repeat(600 * 1024 + 123);
  const buffer = Buffer.from(text, 'utf8');
  const reader = makeReader({ 'app.log': buffer });
  const session = createPreviewSession(reader.readPage);
  const preview = await session.open('app.log');
  assert.equal(previewChunkInfo(preview).canLoadAll, false);
  assert.equal(previewChunkInfo(preview).chunk, 32768);

  await session.loadPages(preview, READ_CHUNK_PAGES);
  assert.equal(reader.calls.length, 1 + READ_CHUNK_PAGES);
  assert.equal(preview.loadedBytes, READ_PAGE + READ_CHUNK_PAGES * READ_PAGE);
  assert.equal(preview.content.length, preview.loadedBytes);
  assert.equal(preview.hasMore, true);

  await session.loadPages(preview, READ_CHUNK_PAGES);
  assert.equal(reader.calls.length, 1 + READ_CHUNK_PAGES * 2);
  assert.equal(preview.loadedBytes, READ_PAGE + READ_CHUNK_PAGES * READ_PAGE * 2);
  assert.equal(preview.content, text.slice(0, preview.loadedBytes));
});

test('a 1 MB file completes with 128 page reads on load-all', async () => {
  const buffer = Buffer.alloc(1024 * 1024, 0x61);
  const reader = makeReader({ 'max.txt': buffer });
  const session = createPreviewSession(reader.readPage);
  const preview = await session.open('max.txt');
  assert.equal(previewChunkInfo(preview).canLoadAll, false);
  await session.loadPages(preview, Infinity);
  assert.equal(preview.hasMore, false);
  assert.equal(preview.loadedBytes, buffer.length);
  assert.equal(preview.content.length, buffer.length);
  assert.equal(reader.calls.length, buffer.length / READ_PAGE);
});

test('open errors map to readable messages and a retry can recover', async () => {
  let attempts = 0;
  const session = createPreviewSession(async function (path, offset, length) {
    attempts += 1;
    if (attempts === 1) throw Object.assign(new Error('file_too_large'), { code: 'file_too_large' });
    return pageResult(Buffer.from('ok\n', 'utf8'), path, offset, length);
  });
  const failed = await session.open('big.bin');
  assert.match(failed.error, /1 MB/);
  assert.equal(failed.content, undefined);

  const retried = await session.open('big.bin');
  assert.equal(retried.error, undefined);
  assert.equal(retried.content, 'ok\n');
  assert.equal(attempts, 2);
});

test('a failed page keeps loaded content and retries from that exact byte offset', async () => {
  const buffer = Buffer.from('a'.repeat(READ_PAGE * 6), 'utf8');
  let failOnce = true;
  const offsets = [];
  const session = createPreviewSession(async function (path, offset, length) {
    offsets.push(offset);
    if (offset === READ_PAGE * 2 && failOnce) {
      failOnce = false;
      throw Object.assign(new Error('permission_denied'), { code: 'permission_denied' });
    }
    return pageResult(buffer, path, offset, length);
  });
  const preview = await session.open('f.txt');
  await session.loadPages(preview, READ_CHUNK_PAGES);
  assert.equal(preview.loadingMore, false);
  assert.equal(preview.moreError, '没有读取这个文件的权限。');
  assert.equal(preview.loadedBytes, READ_PAGE * 2);
  assert.equal(preview.content.length, READ_PAGE * 2);
  assert.equal(preview.hasMore, true);

  await session.loadPages(preview, READ_CHUNK_PAGES);
  assert.equal(preview.moreError, null);
  assert.deepEqual(offsets, [0, 8192, 16384, 16384, 24576, 32768, 40960]);
  assert.equal(preview.content, buffer.toString('utf8'));
  assert.equal(preview.hasMore, false);
  assert.equal(preview.loadedBytes, buffer.length);
});

test('a mismatched page offset aborts loading and preserves prior content', async () => {
  const buffer = Buffer.from('b'.repeat(READ_PAGE * 3), 'utf8');
  let corruptOnce = true;
  const session = createPreviewSession(async function (path, offset, length) {
    const result = pageResult(buffer, path, offset, length);
    if (offset === READ_PAGE && corruptOnce) {
      corruptOnce = false;
      result.offset = offset + 1;
    }
    return result;
  });
  const preview = await session.open('g.txt');
  await session.loadPages(preview, READ_CHUNK_PAGES);
  assert.equal(preview.moreError, PREVIEW_ERRORS.preview_file_changed);
  assert.equal(preview.loadingMore, false);
  assert.equal(preview.loadedBytes, READ_PAGE);
  assert.equal(preview.hasMore, true);
  assert.equal(preview.content.length, READ_PAGE);
});

test('a stale first-page response does not overwrite a newer open', async () => {
  const pending = new Map();
  const session = createPreviewSession(function (path, offset, length) {
    return new Promise(function (resolve) {
      pending.set(path, function () {
        resolve(pageResult(Buffer.from(path, 'utf8'), path, offset, length));
      });
    });
  });
  const openingA = session.open('a.txt');
  const openingB = session.open('b.txt');
  pending.get('b.txt')();
  const b = await openingB;
  assert.equal(b.path, 'b.txt');
  assert.equal(b.content, 'b.txt');
  pending.get('a.txt')();
  const a = await openingA;
  assert.equal(a, null);
});

test('invalidating during paging stops the loop and ignores late responses', async () => {
  const buffer = Buffer.from('c'.repeat(READ_PAGE * 5), 'utf8');
  const calls = [];
  let releasePage = null;
  const session = createPreviewSession(async function (path, offset, length) {
    calls.push({ path: path, offset: offset, length: length });
    if (offset === READ_PAGE && releasePage === null) {
      await new Promise(function (resolve) { releasePage = resolve; });
    }
    return pageResult(buffer, path, offset, length);
  });
  const previewA = await session.open('a.txt');
  const contentBefore = previewA.content;
  const job = session.loadPages(previewA, READ_CHUNK_PAGES);
  assert.equal(typeof releasePage, 'function');

  const previewB = await session.open('b.txt');
  assert.equal(previewB.path, 'b.txt');
  releasePage();
  const stale = await job;

  assert.equal(stale.loadingMore, false);
  assert.equal(stale.content, contentBefore);
  assert.equal(stale.hasMore, true);
  assert.deepEqual(calls.map(function (call) { return call.path; }), ['a.txt', 'a.txt', 'b.txt']);
  assert.equal(calls.length, 3);

  session.invalidate();
  await session.loadPages(previewB, READ_CHUNK_PAGES);
  assert.equal(calls.length, 3);
});
