/* ArchSim Shared Browser Utilities (escapeHtml, clipboard, file download, toast) */
(function (global) {
  'use strict';

  function escapeHtml(value) {
    return String(value ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  async function copyToClipboard(text) {
    const str = String(text ?? '');
    if (!str) return false;
    try {
      if (global.navigator && global.navigator.clipboard && global.navigator.clipboard.writeText) {
        await global.navigator.clipboard.writeText(str);
        return true;
      }
    } catch (_) {
      // Fallback to execCommand below
    }
    const doc = global.document;
    if (!doc || !doc.body) return false;
    const ta = doc.createElement('textarea');
    ta.value = str;
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    doc.body.appendChild(ta);
    ta.select();
    let ok = false;
    try {
      ok = Boolean(doc.execCommand('copy'));
    } catch (_) {
      ok = false;
    }
    doc.body.removeChild(ta);
    return ok;
  }

  function downloadTextFile(filename, text, mime) {
    const doc = global.document;
    if (!doc || !doc.body) return;
    const blob = new Blob([text], { type: mime || 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = doc.createElement('a');
    a.href = url;
    a.download = filename;
    doc.body.appendChild(a);
    a.click();
    doc.body.removeChild(a);
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  function showToast(message, kind = 'ok') {
    const doc = global.document;
    if (!doc || !message) return;
    const stack = doc.getElementById('toast-stack');
    if (!stack) return;
    const item = doc.createElement('div');
    item.className = `toast-item ${kind === 'err' ? 'toast-err' : 'toast-ok'}`;
    item.textContent = String(message);
    stack.appendChild(item);
    setTimeout(() => {
      item.style.opacity = '0';
      item.style.transform = 'translateY(6px)';
      setTimeout(() => item.remove(), 220);
    }, 2600);
  }

  global.ArchSimUtils = {
    escapeHtml,
    copyToClipboard,
    downloadTextFile,
    showToast,
  };
})(window);
