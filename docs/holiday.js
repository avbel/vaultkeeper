(() => {
  'use strict';

  const isNewYearSeason = (date = new Date()) => {
    const month = date.getMonth() + 1;
    const day = date.getDate();
    return (month === 12 && day >= 20) || (month === 1 && day <= 8);
  };

  if (!isNewYearSeason()) return;

  const root = document.documentElement;
  root.classList.add('is-newyear');

  const santaHatSvg = (id) => `
    <svg class="ny-santa-hat" viewBox="0 0 64 54" aria-hidden="true" focusable="false">
      <defs>
        <linearGradient id="ny-hat-red-${id}" x1="0.15" y1="0.05" x2="0.85" y2="0.95">
          <stop offset="0" stop-color="#f43f5e"/>
          <stop offset="0.48" stop-color="#dc2626"/>
          <stop offset="1" stop-color="#991b1b"/>
        </linearGradient>
        <linearGradient id="ny-hat-fur-${id}" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0" stop-color="#ffffff"/>
          <stop offset="0.72" stop-color="#eef4fc"/>
          <stop offset="1" stop-color="#cbd9eb"/>
        </linearGradient>
      </defs>
      <!-- Drooping velvet crown -->
      <path d="M9 36 C12 18, 25 6, 40 10 C49 12, 54 20, 56 31 C50 26, 44 22, 37 22 C33 22, 30 27, 42 36 Z"
        fill="url(#ny-hat-red-${id})" stroke="#7f1d1d" stroke-opacity="0.28" stroke-width="1.2" stroke-linejoin="round"/>
      <!-- Soft velvet highlight -->
      <path d="M16 28 C19 18, 27 12, 37 13"
        fill="none" stroke="#ffffff" stroke-opacity="0.34" stroke-width="2.4" stroke-linecap="round"/>
      <!-- Fluffy white brim -->
      <path d="M6 39 C4 35, 8 31, 13 32 C17 29, 24 29, 28 32 C33 29, 40 30, 44 33 C48 32, 52 36, 49 41 C47 45, 41 46, 36 44 C31 47, 23 47, 18 44 C12 46, 7 43, 6 39 Z"
        fill="url(#ny-hat-fur-${id})" stroke="#8fa6c2" stroke-opacity="0.45" stroke-width="1.1"/>
      <!-- Pom-pom -->
      <circle cx="56" cy="34" r="6.4" fill="url(#ny-hat-fur-${id})" stroke="#8fa6c2" stroke-opacity="0.45" stroke-width="1.1"/>
      <circle cx="54.2" cy="32" r="2" fill="#ffffff" fill-opacity="0.9"/>
    </svg>
  `;

  const garlandSegmentSvg = (idx) => `
    <svg class="ny-garland-seg" viewBox="0 0 180 32" aria-hidden="true" focusable="false">
      <!-- Scalloped evergreen cord -->
      <path d="M0 3 Q45 20 90 3 Q135 20 180 3" fill="none" stroke="var(--ny-cord)" stroke-width="2.4" stroke-linecap="round"/>
      <!-- Pine sprigs along cord -->
      <path d="M14 9 L10 4 M14 9 L19 5 M34 12 L30 7 M34 12 L39 8 M56 12 L52 7 M56 12 L61 8 M76 8 L72 3 M76 8 L81 4 M104 8 L100 3 M104 8 L109 4 M124 12 L120 7 M124 12 L129 8 M146 12 L142 7 M146 12 L151 8 M166 9 L162 4 M166 9 L171 5"
        stroke="var(--ny-pine-2)" stroke-width="1.35" stroke-linecap="round" opacity="0.82"/>
      <!-- Bulb 1: warm gold -->
      <g class="ny-bulb ny-bulb--${idx % 2 === 0 ? 'a' : 'c'}" transform="translate(26, 11)">
        <circle cx="0" cy="8.5" r="9.5" fill="#fbbf24" class="ny-bulb-glow"/>
        <rect x="-2.1" y="0" width="4.2" height="3.2" rx="0.8" fill="#9ca3af"/>
        <g class="ny-bulb-glass">
          <path d="M-2.2 3 C-4.3 5.2 -4.2 10.6 0 12.2 C4.2 10.6 4.3 5.2 2.2 3 Z" fill="#f59e0b"/>
          <ellipse cx="-1.3" cy="6.2" rx="1" ry="1.8" fill="#fef3c7" fill-opacity="0.95"/>
        </g>
      </g>
      <!-- Bulb 2: ruby red -->
      <g class="ny-bulb ny-bulb--${idx % 2 === 0 ? 'b' : 'd'}" transform="translate(62, 11)">
        <circle cx="0" cy="8.5" r="9.5" fill="#fb7185" class="ny-bulb-glow"/>
        <rect x="-2.1" y="0" width="4.2" height="3.2" rx="0.8" fill="#9ca3af"/>
        <g class="ny-bulb-glass">
          <path d="M-2.2 3 C-4.3 5.2 -4.2 10.6 0 12.2 C4.2 10.6 4.3 5.2 2.2 3 Z" fill="#e11d48"/>
          <ellipse cx="-1.3" cy="6.2" rx="1" ry="1.8" fill="#ffe4e6" fill-opacity="0.95"/>
        </g>
      </g>
      <!-- Bulb 3: sapphire blue (Vaultkeeper accent) -->
      <g class="ny-bulb ny-bulb--${idx % 2 === 0 ? 'c' : 'a'}" transform="translate(116, 11)">
        <circle cx="0" cy="8.5" r="9.5" fill="#60a5fa" class="ny-bulb-glow"/>
        <rect x="-2.1" y="0" width="4.2" height="3.2" rx="0.8" fill="#9ca3af"/>
        <g class="ny-bulb-glass">
          <path d="M-2.2 3 C-4.3 5.2 -4.2 10.6 0 12.2 C4.2 10.6 4.3 5.2 2.2 3 Z" fill="#2563eb"/>
          <ellipse cx="-1.3" cy="6.2" rx="1" ry="1.8" fill="#dbeafe" fill-opacity="0.95"/>
        </g>
      </g>
      <!-- Bulb 4: emerald -->
      <g class="ny-bulb ny-bulb--${idx % 2 === 0 ? 'd' : 'b'}" transform="translate(152, 11)">
        <circle cx="0" cy="8.5" r="9.5" fill="#4ade80" class="ny-bulb-glow"/>
        <rect x="-2.1" y="0" width="4.2" height="3.2" rx="0.8" fill="#9ca3af"/>
        <g class="ny-bulb-glass">
          <path d="M-2.2 3 C-4.3 5.2 -4.2 10.6 0 12.2 C4.2 10.6 4.3 5.2 2.2 3 Z" fill="#16a34a"/>
          <ellipse cx="-1.3" cy="6.2" rx="1" ry="1.8" fill="#dcfce7" fill-opacity="0.95"/>
        </g>
      </g>
    </svg>
  `;

  const ornamentSvg = ({ id, c1, c2, c3, cordLen, motif }) => {
    const cy = cordLen + 26;
    const totalH = cy + 20;
    const motifMarkup =
      motif === 'snowflake'
        ? `<g transform="translate(22, ${cy})" stroke="#ffffff" stroke-opacity="0.62" stroke-width="1.3" stroke-linecap="round">
             <line x1="0" y1="-8" x2="0" y2="8"/>
             <line x1="-7" y1="-4" x2="7" y2="4"/>
             <line x1="-7" y1="4" x2="7" y2="-4"/>
             <circle cx="0" cy="0" r="2.1" fill="#ffffff" fill-opacity="0.5" stroke="none"/>
           </g>`
        : `<g fill="#ffffff" fill-opacity="0.58">
             <path d="M7 ${cy - 2} Q22 ${cy + 5} 37 ${cy - 2}" fill="none" stroke="#fef3c7" stroke-opacity="0.72" stroke-width="1.5"/>
             <circle cx="14" cy="${cy + 1}" r="1.4"/>
             <circle cx="22" cy="${cy + 2.5}" r="1.6"/>
             <circle cx="30" cy="${cy + 1}" r="1.4"/>
           </g>`;
    return `
      <svg viewBox="0 0 44 ${totalH}" aria-hidden="true" focusable="false">
        <defs>
          <radialGradient id="ny-bauble-${id}" cx="0.34" cy="0.3" r="0.78">
            <stop offset="0" stop-color="${c1}"/>
            <stop offset="0.52" stop-color="${c2}"/>
            <stop offset="1" stop-color="${c3}"/>
          </radialGradient>
        </defs>
        <line x1="22" y1="0" x2="22" y2="${cordLen + 5}" stroke="var(--ny-thread)" stroke-width="1.35"/>
        <circle cx="22" cy="${cordLen + 6.5}" r="2.5" fill="none" stroke="#d4a64a" stroke-width="1.4"/>
        <rect x="17.5" y="${cordLen + 8.5}" width="9" height="4.8" rx="1.4" fill="#d4a64a"/>
        <line x1="18.2" y1="${cordLen + 11}" x2="25.8" y2="${cordLen + 11}" stroke="#8a6318" stroke-opacity="0.45" stroke-width="1"/>
        <circle cx="22" cy="${cy}" r="15.5" fill="url(#ny-bauble-${id})"/>
        ${motifMarkup}
        <ellipse cx="16.2" cy="${cy - 6.2}" rx="4.2" ry="6.2" transform="rotate(-24 16.2 ${cy - 6.2})" fill="#ffffff" fill-opacity="0.42"/>
        <circle cx="14.2" cy="${cy - 9}" r="1.8" fill="#ffffff" fill-opacity="0.82"/>
      </svg>
    `;
  };

  const treeSvg = (id, { detailed = true } = {}) => `
    <svg viewBox="0 0 120 156" aria-hidden="true" focusable="false">
      <defs>
        <linearGradient id="ny-tree-g-${id}" x1="0.2" y1="0" x2="0.8" y2="1">
          <stop offset="0" stop-color="var(--ny-pine-3)"/>
          <stop offset="0.58" stop-color="var(--ny-pine-2)"/>
          <stop offset="1" stop-color="var(--ny-pine-1)"/>
        </linearGradient>
        <linearGradient id="ny-tree-snow-${id}" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0" stop-color="var(--ny-snow-top)"/>
          <stop offset="1" stop-color="var(--ny-snow-mid)"/>
        </linearGradient>
        <radialGradient id="ny-star-glow-${id}" cx="0.5" cy="0.5" r="0.5">
          <stop offset="0" stop-color="var(--ny-star-glow)"/>
          <stop offset="1" stop-color="transparent"/>
        </radialGradient>
      </defs>
      <!-- Trunk -->
      <rect x="52" y="128" width="16" height="22" rx="2.5" fill="#6b4423"/>
      <rect x="52" y="128" width="6" height="22" rx="2" fill="#82552d" fill-opacity="0.55"/>
      <!-- Tier 1 (bottom) -->
      <path d="M60 76 L10 132 Q60 140 110 132 Z" fill="var(--ny-pine-dark)"/>
      <path d="M60 72 L12 128 Q60 136 108 128 Z" fill="url(#ny-tree-g-${id})"/>
      <path d="M12 128 Q24 123 34 129 Q46 122 60 128 Q74 122 86 129 Q98 123 108 128 Q94 134 60 133 Q26 134 12 128 Z" fill="url(#ny-tree-snow-${id})"/>
      <!-- Tier 2 -->
      <path d="M60 50 L20 100 Q60 107 100 100 Z" fill="var(--ny-pine-dark)"/>
      <path d="M60 47 L22 97 Q60 104 98 97 Z" fill="url(#ny-tree-g-${id})"/>
      <path d="M22 97 Q33 92 43 97 Q52 92 60 96 Q70 91 80 97 Q90 92 98 97 Q82 103 60 102 Q38 103 22 97 Z" fill="url(#ny-tree-snow-${id})"/>
      <!-- Tier 3 -->
      <path d="M60 28 L31 69 Q60 75 89 69 Z" fill="var(--ny-pine-dark)"/>
      <path d="M60 25 L33 66 Q60 72 87 66 Z" fill="url(#ny-tree-g-${id})"/>
      <path d="M33 66 Q44 61 52 66 Q60 61 69 66 Q79 61 87 66 Q74 71 60 70 Q46 71 33 66 Z" fill="url(#ny-tree-snow-${id})"/>
      <!-- Tier 4 (top) -->
      <path d="M60 12 L42 42 Q60 47 78 42 Z" fill="url(#ny-tree-g-${id})"/>
      <path d="M49 30 L60 12 L71 30 Q65 27 60 31 Q55 27 49 30 Z" fill="url(#ny-tree-snow-${id})"/>
      ${
        detailed
          ? `<!-- Delicate gold garland -->
             <path d="M45 48 Q60 56 76 47" fill="none" stroke="#f5c95e" stroke-width="1.5" stroke-linecap="round" stroke-opacity="0.88"/>
             <path d="M33 78 Q60 89 88 76" fill="none" stroke="#f5c95e" stroke-width="1.6" stroke-linecap="round" stroke-opacity="0.88"/>
             <path d="M23 111 Q60 124 98 109" fill="none" stroke="#f5c95e" stroke-width="1.7" stroke-linecap="round" stroke-opacity="0.88"/>
             <!-- Mini ornaments -->
             <circle cx="52" cy="52" r="3.4" fill="#e11d48"/>
             <circle cx="69" cy="55" r="3.1" fill="#60a5fa"/>
             <circle cx="43" cy="82" r="3.6" fill="#fbbf24"/>
             <circle cx="62" cy="87" r="3.8" fill="#e11d48"/>
             <circle cx="78" cy="80" r="3.4" fill="#34d399"/>
             <circle cx="34" cy="115" r="4.1" fill="#60a5fa"/>
             <circle cx="53" cy="118" r="3.9" fill="#fbbf24"/>
             <circle cx="72" cy="120" r="4.2" fill="#e11d48"/>
             <circle cx="88" cy="112" r="3.6" fill="#fbbf24"/>`
          : `<!-- Minimal ornaments for small tree -->
             <circle cx="54" cy="54" r="3.8" fill="#e11d48"/>
             <circle cx="68" cy="58" r="3.5" fill="#fbbf24"/>
             <circle cx="44" cy="86" r="4" fill="#60a5fa"/>
             <circle cx="74" cy="85" r="4.1" fill="#e11d48"/>
             <circle cx="58" cy="117" r="4.4" fill="#fbbf24"/>
             <circle cx="80" cy="114" r="3.8" fill="#60a5fa"/>`
      }
      <!-- Star topper -->
      <circle cx="60" cy="13" r="14" fill="url(#ny-star-glow-${id})" class="ny-tree-star"/>
      <polygon points="60,2 62.8,9.2 70.6,9.7 64.5,14.6 66.5,22.2 60,17.8 53.5,22.2 55.5,14.6 49.4,9.7 57.2,9.2"
        fill="#fbbf24" stroke="#fef3c7" stroke-width="0.9" stroke-linejoin="round" class="ny-tree-star"/>
    </svg>
  `;

  const snowTopTileSvg = () => `
    <svg viewBox="0 0 240 14" preserveAspectRatio="none" aria-hidden="true" focusable="false">
      <path d="M0 0 L240 0 L240 4 C224 10, 210 3, 194 8 C176 13, 162 5, 146 9 C130 13, 114 4, 96 10 C80 14, 62 5, 44 9 C28 13, 14 6, 0 4 Z"
        fill="var(--ny-snow-top)" stroke="var(--ny-snow-line)" stroke-width="1"/>
    </svg>
  `;

  const snowBottomTileSvg = () => `
    <svg viewBox="0 0 260 11" preserveAspectRatio="none" aria-hidden="true" focusable="false">
      <path d="M0 11 L0 6 C18 2, 34 6, 52 3 C74 -0.5, 92 6, 114 4 C138 1.5, 156 7, 178 3 C202 -0.5, 224 5, 244 3 C252 2.2, 256 4, 260 6 L260 11 Z"
        fill="var(--ny-snow-top)" stroke="var(--ny-snow-line)" stroke-width="1"/>
    </svg>
  `;

  const footerSnowTopTileSvg = () => `
    <svg viewBox="0 0 360 30" preserveAspectRatio="none" aria-hidden="true" focusable="false">
      <!-- Background icy drift -->
      <path d="M0 30 L0 16 C32 4, 66 18, 102 12 C142 5, 178 19, 218 11 C258 3, 294 17, 330 12 C346 10, 354 13, 360 16 L360 30 Z"
        fill="var(--ny-snow-mid)"/>
      <!-- Foreground crisp snow ridge -->
      <path d="M0 30 L0 21 C26 11, 56 23, 88 15 C124 7, 156 22, 196 16 C234 10, 268 24, 308 15 C330 10, 348 15, 360 21 L360 30 Z"
        fill="var(--ny-snow-top)" stroke="var(--ny-snow-line)" stroke-width="1.2"/>
    </svg>
  `;

  const footerSnowBottomTileSvg = () => `
    <svg viewBox="0 0 320 16" preserveAspectRatio="none" aria-hidden="true" focusable="false">
      <path d="M0 16 L0 9 C28 3, 62 10, 96 6 C132 1.5, 168 10, 206 6 C244 2, 280 9, 320 9 L320 16 Z"
        fill="var(--ny-snow-top)" stroke="var(--ny-snow-line)" stroke-width="1"/>
    </svg>
  `;

  const fillRepeated = (container, tileWidth, renderFn) => {
    const count = Math.ceil((window.innerWidth || 1440) / tileWidth) + 2;
    if (container.childElementCount === count) return;
    const html = [];
    for (let i = 0; i < count; i += 1) html.push(renderFn(i));
    container.innerHTML = html.join('');
  };

  const wrapLogoWithHat = (selector, modifier, id) => {
    document.querySelectorAll(selector).forEach((img, index) => {
      if (img.parentElement && img.parentElement.classList.contains('ny-logo-wrap')) return;
      const wrap = document.createElement('span');
      wrap.className = `ny-logo-wrap ny-logo-wrap--${modifier}`;
      img.parentNode.insertBefore(wrap, img);
      wrap.appendChild(img);
      wrap.insertAdjacentHTML('beforeend', santaHatSvg(`${id}-${index}`));
    });
  };

  const mountDecorations = () => {
    if (document.querySelector('.ny-header-decor')) return;

    // 1. Santa's hat on Vaultkeeper logos (header, closing CTA, footer)
    wrapLogoWithHat('.site-header .brand-logo', 'header', 'hdr');
    wrapLogoWithHat('.final-card .final-logo', 'final', 'cta');
    wrapLogoWithHat('.site-footer .footer-logo', 'footer', 'ftr');

    // 2. Header snow, garland & hanging ornaments
    const header = document.querySelector('.site-header');
    let headerSnowTop = null;
    let headerSnowBottom = null;
    let headerGarland = null;

    if (header) {
      const decor = document.createElement('div');
      decor.className = 'ny-decor ny-header-decor';
      decor.setAttribute('aria-hidden', 'true');
      decor.innerHTML = `
        <div class="ny-header-snow-top"></div>
        <div class="ny-header-snow-bottom"></div>
        <div class="ny-garland"></div>
        <div class="ny-header-ornaments">
          <div class="ny-ornament ny-ornament--hl1">
            ${ornamentSvg({ id: 'hl1', c1: '#fda4af', c2: '#e11d48', c3: '#881337', cordLen: 26, motif: 'snowflake' })}
          </div>
          <div class="ny-ornament ny-ornament--hl2">
            ${ornamentSvg({ id: 'hl2', c1: '#fef08a', c2: '#d97706', c3: '#78350f', cordLen: 16, motif: 'band' })}
          </div>
          <div class="ny-ornament ny-ornament--hr1">
            ${ornamentSvg({ id: 'hr1', c1: '#93c5fd', c2: '#2563eb', c3: '#1e3a8a', cordLen: 24, motif: 'snowflake' })}
          </div>
          <div class="ny-ornament ny-ornament--hr2">
            ${ornamentSvg({ id: 'hr2', c1: '#86efac', c2: '#16a34a', c3: '#14532d', cordLen: 15, motif: 'band' })}
          </div>
        </div>
      `;
      header.insertBefore(decor, header.firstChild);
      headerSnowTop = decor.querySelector('.ny-header-snow-top');
      headerSnowBottom = decor.querySelector('.ny-header-snow-bottom');
      headerGarland = decor.querySelector('.ny-garland');
    }

    // 3. Closing CTA card hanging ornaments
    const finalCard = document.querySelector('.final-card');
    if (finalCard) {
      const cardDecor = document.createElement('div');
      cardDecor.className = 'ny-decor ny-card-ornaments';
      cardDecor.setAttribute('aria-hidden', 'true');
      cardDecor.innerHTML = `
        <div class="ny-ornament ny-ornament--card-l">
          ${ornamentSvg({ id: 'cl', c1: '#fef08a', c2: '#d97706', c3: '#78350f', cordLen: 18, motif: 'band' })}
        </div>
        <div class="ny-ornament ny-ornament--card-r">
          ${ornamentSvg({ id: 'cr', c1: '#fda4af', c2: '#e11d48', c3: '#881337', cordLen: 22, motif: 'snowflake' })}
        </div>
      `;
      finalCard.insertBefore(cardDecor, finalCard.firstChild);
    }

    // 4. Footer snowdrift, garland & tree clusters
    const footer = document.querySelector('.site-footer');
    let footerSnowTop = null;
    let footerSnowBottom = null;
    let footerGarland = null;

    if (footer) {
      const fDecor = document.createElement('div');
      fDecor.className = 'ny-decor ny-footer-decor';
      fDecor.setAttribute('aria-hidden', 'true');
      fDecor.innerHTML = `
        <div class="ny-footer-trees">
          <div class="ny-footer-trees-inner">
            <div class="ny-footer-tree ny-footer-tree--l1">${treeSvg('f-l1', { detailed: true })}</div>
            <div class="ny-footer-tree ny-footer-tree--l2">${treeSvg('f-l2', { detailed: false })}</div>
            <div class="ny-footer-tree ny-footer-tree--r1">${treeSvg('f-r1', { detailed: true })}</div>
            <div class="ny-footer-tree ny-footer-tree--r2">${treeSvg('f-r2', { detailed: true })}</div>
            <div class="ny-footer-tree ny-footer-tree--r3">${treeSvg('f-r3', { detailed: false })}</div>
          </div>
        </div>
        <div class="ny-footer-snow-top"></div>
        <div class="ny-garland ny-garland--footer"></div>
        <div class="ny-footer-snow-bottom"></div>
      `;
      footer.insertBefore(fDecor, footer.firstChild);
      footerSnowTop = fDecor.querySelector('.ny-footer-snow-top');
      footerGarland = fDecor.querySelector('.ny-garland--footer');
      footerSnowBottom = fDecor.querySelector('.ny-footer-snow-bottom');
    }

    // 5. Subtle ambient snowfall
    if (!window.matchMedia('(prefers-reduced-motion: reduce)').matches) {
      const snowfall = document.createElement('div');
      snowfall.className = 'ny-snowfall';
      snowfall.setAttribute('aria-hidden', 'true');
      const flakes = [
        [4, 4, 15, -2, 18, 0.55],
        [11, 3, 18, -9, -14, 0.45],
        [19, 5, 13, -5, 22, 0.5],
        [27, 3, 20, -14, -18, 0.4],
        [35, 4, 16, -7, 16, 0.55],
        [43, 3, 22, -11, -12, 0.35],
        [52, 5, 14, -3, 20, 0.48],
        [61, 3, 19, -15, -16, 0.42],
        [69, 4, 15, -6, 15, 0.52],
        [77, 3, 21, -12, -20, 0.4],
        [85, 5, 13, -4, 18, 0.5],
        [93, 4, 17, -10, -15, 0.46],
        [15, 4, 17, -13, 14, 0.38],
        [48, 3, 23, -16, -16, 0.34],
        [73, 5, 16, -8, 22, 0.44],
        [89, 3, 20, -1, -12, 0.4],
      ];
      snowfall.innerHTML = flakes
        .map(
          ([x, size, dur, delay, drift, opacity]) =>
            `<span class="ny-flake" style="--x:${x}%;--s:${size}px;--d:${dur}s;--delay:${delay}s;--drift:${drift}px;--o:${opacity}"></span>`
        )
        .join('');
      document.body.appendChild(snowfall);
    }

    const syncRepeated = () => {
      if (headerSnowTop) fillRepeated(headerSnowTop, 240, snowTopTileSvg);
      if (headerSnowBottom) fillRepeated(headerSnowBottom, 260, snowBottomTileSvg);
      if (headerGarland) fillRepeated(headerGarland, 180, garlandSegmentSvg);
      if (footerSnowTop) fillRepeated(footerSnowTop, 360, footerSnowTopTileSvg);
      if (footerGarland) fillRepeated(footerGarland, 180, garlandSegmentSvg);
      if (footerSnowBottom) fillRepeated(footerSnowBottom, 320, footerSnowBottomTileSvg);
    };

    syncRepeated();
    let resizeTimer = null;
    window.addEventListener(
      'resize',
      () => {
        clearTimeout(resizeTimer);
        resizeTimer = setTimeout(syncRepeated, 120);
      },
      { passive: true }
    );

    requestAnimationFrame(() =>
      requestAnimationFrame(() => root.classList.add('is-newyear-ready'))
    );
  };

  // Load holiday.css lazily only during Dec 20 – Jan 8, then mount DOM with zero flash
  const link = document.createElement('link');
  link.rel = 'stylesheet';
  link.href = 'holiday.css?v=1';
  link.onload = mountDecorations;
  document.head.appendChild(link);
})();
