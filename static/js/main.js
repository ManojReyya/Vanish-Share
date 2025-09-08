function copyShareLink() {
  const input = document.getElementById('shareLink');
  if (!input) return;

  input.select();
  input.setSelectionRange(0, 99999); // for mobile devices

  try {
    const ok = document.execCommand('copy');
    if (!ok && navigator.clipboard) {
      navigator.clipboard.writeText(input.value);
    }
  } catch (e) {
    if (navigator.clipboard) {
      navigator.clipboard.writeText(input.value);
    }
  }
}



// Toggle and render QR for share link
function toggleShareQR() {
  const area = document.getElementById('qrArea');
  const input = document.getElementById('shareLink');
  if (!area || !input) return;

  area.classList.toggle('hidden');
  if (!area.classList.contains('hidden')) {
    // Render QR only when visible
    const container = document.getElementById('qrcode');
    if (!container) return;
    // Clear previous
    container.innerHTML = '';
    const url = (window.qrLink && typeof window.qrLink === 'string' && window.qrLink.trim())
      ? window.qrLink.trim()
      : input.value.trim();
    // Prefer HTTPS in QR in production, but keep localhost HTTP for dev
    let finalUrl = url;
    try {
      const u = new URL(url);
      const isLocalhost = ['localhost', '127.0.0.1', '::1'].includes(u.hostname);
      if (!isLocalhost && u.protocol !== 'https:') { u.protocol = 'https:'; }
      finalUrl = u.toString();
    } catch (e) {
      // if not a valid URL, keep as is
    }
    // Fallback if library missing
    if (typeof QRCode === 'undefined') {
      container.textContent = 'QR library not loaded';
      return;
    }
    new QRCode(container, {
      text: finalUrl,
      width: 192,
      height: 192,
      colorDark: '#000000',
      colorLight: '#ffffff',
      correctLevel: QRCode.CorrectLevel.M
    });
  }
}

// Download QR as PNG
function downloadShareQR() {
  const container = document.getElementById('qrcode');
  if (!container) return;
  // qrcodejs renders either <img> or <canvas>
  const img = container.querySelector('img');
  const canvas = container.querySelector('canvas');
  let dataUrl = null;
  if (img && img.src) {
    dataUrl = img.src;
  } else if (canvas) {
    dataUrl = canvas.toDataURL('image/png');
  }
  if (!dataUrl) return;
  const a = document.createElement('a');
  a.href = dataUrl;
  a.download = 'vanishshare-qr.png';
  document.body.appendChild(a);
  a.click();
  a.remove();
}