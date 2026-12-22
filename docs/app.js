(() => {
  'use strict';

  const reduceMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  const $ = (sel, root = document) => root.querySelector(sel);
  const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));

  // 1. Word-by-word headline split for staggered hero entrance
  const splitHeading = $('[data-split]');
  if (splitHeading) {
    let idx = 0;
    const wrapTextNodes = (node) => {
      Array.from(node.childNodes).forEach((child) => {
        if (child.nodeType === 3) {
          const frag = document.createDocumentFragment();
          child.textContent.split(/(\s+)/).forEach((part) => {
            if (!part) return;
            if (/^\s+$/.test(part)) {
              frag.append(part);
            } else {
              const span = document.createElement('span');
              span.className = 'w';
              span.style.setProperty('--i', idx++);
              span.textContent = part;
              frag.append(span);
            }
          });
          child.replaceWith(frag);
        } else if (child.nodeType === 1) {
          wrapTextNodes(child);
        }
      });
    };
    wrapTextNodes(splitHeading);
    document.documentElement.classList.add('split');
  }

  // 2. Hero entrance once fonts and hero screenshot are ready (capped at 700ms)
  {
    const waits = [];
    if (document.fonts && document.fonts.ready) {
      waits.push(document.fonts.ready);
    }
    const visibleHeroImg = $('#heroShot img');
    if (visibleHeroImg && visibleHeroImg.decode) {
      waits.push(visibleHeroImg.decode().catch(() => {}));
    }
    let revealed = false;
    const markReady = () => {
      if (revealed) return;
      revealed = true;
      requestAnimationFrame(() =>
        requestAnimationFrame(() => document.documentElement.classList.add('ready'))
      );
      setTimeout(() => document.documentElement.classList.add('ready'), 120);
    };
    Promise.race([Promise.all(waits), new Promise((r) => setTimeout(r, 700))]).then(markReady);
  }

  // 3. Sticky header glass state + scroll-driven 3D hero screenshot straightening
  const siteHeader = $('.site-header');
  const heroShot = $('#heroShot');
  let scrollRaf = null;

  const updateOnScroll = () => {
    scrollRaf = null;
    if (siteHeader) {
      siteHeader.classList.toggle('scrolled', window.scrollY > 16);
    }
    if (reduceMotion || !heroShot) return;

    const rect = heroShot.getBoundingClientRect();
    const vh = window.innerHeight || 800;
    const progress = Math.min(1, Math.max(0, (vh - rect.top) / (vh * 0.82)));
    const eased = 1 - Math.pow(1 - progress, 3);
    heroShot.style.setProperty('--tilt', `${(14 * (1 - eased)).toFixed(2)}deg`);
    heroShot.style.setProperty('--lift', (0.93 + 0.07 * eased).toFixed(4));
  };

  const scheduleScroll = () => {
    if (scrollRaf === null) {
      scrollRaf = requestAnimationFrame(updateOnScroll);
    }
  };

  window.addEventListener('scroll', scheduleScroll, { passive: true });
  window.addEventListener('resize', scheduleScroll, { passive: true });
  updateOnScroll();

  // 4. Staggered scroll reveals, played once
  const revealNodes = $$('[data-rv]');
  if (revealNodes.length > 0) {
    revealNodes.forEach((el) => {
      const siblings = Array.from(el.parentElement.children).filter((c) =>
        c.hasAttribute('data-rv')
      );
      el.style.setProperty('--i', Math.min(siblings.indexOf(el), 5));
    });

    if (reduceMotion || !('IntersectionObserver' in window)) {
      revealNodes.forEach((el) => el.classList.add('in'));
    } else {
      const revealObserver = new IntersectionObserver(
        (entries) => {
          entries.forEach((entry) => {
            if (!entry.isIntersecting) return;
            entry.target.classList.add('in');
            revealObserver.unobserve(entry.target);
          });
        },
        { rootMargin: '120px 0px -24px 0px', threshold: 0.04 }
      );
      revealNodes.forEach((el) => revealObserver.observe(el));
    }
  }

  // 5. Quick Panel demo: plays once when it comes into view, then offers a replay
  const demo = $('[data-demo]');
  const demoReplay = $('[data-demo-replay]');
  if (demo && demoReplay && !reduceMotion && 'IntersectionObserver' in window) {
    const demoObserver = new IntersectionObserver(
      (entries) => {
        if (!entries.some((entry) => entry.isIntersecting)) return;
        demo.classList.add('play');
        demoObserver.disconnect();
      },
      { threshold: 0.6 }
    );
    demoObserver.observe(demo);
    demoReplay.hidden = false; // fades in after the first run

    demoReplay.addEventListener('click', () => {
      demo.classList.add('reset');
      void demo.offsetWidth; // restart the CSS animations
      demo.classList.remove('reset');
    });
  } else if (demo) {
    demo.classList.add('play');
  }

  // 6. Pointer-tracking glow on cards
  if (!reduceMotion) {
    $$('.card').forEach((card) => {
      card.addEventListener('pointermove', (event) => {
        const rect = card.getBoundingClientRect();
        card.style.setProperty('--mx', `${(event.clientX - rect.left).toFixed(1)}px`);
        card.style.setProperty('--my', `${(event.clientY - rect.top).toFixed(1)}px`);
      });
    });
  }

  // 7. Screenshot theme switchers (System | Light | Dark). Only the shown image is loaded.
  const screenshotThemeButtons = $$('[data-screenshot-theme-btn]');
  const setScreenshotTheme = (mode) => {
    const normalized = mode === 'light' || mode === 'dark' ? mode : 'system';
    document.documentElement.setAttribute('data-screenshot-theme', normalized);
    $$('[data-dark-source]').forEach((source) => {
      source.media = { light: 'not all', dark: 'all', system: '(prefers-color-scheme: dark)' }[normalized];
    });
    screenshotThemeButtons.forEach((btn) => {
      const active = btn.getAttribute('data-screenshot-theme-btn') === normalized;
      btn.setAttribute('aria-pressed', active ? 'true' : 'false');
      btn.classList.toggle('is-active', active);
    });
  };

  if (screenshotThemeButtons.length > 0) {
    setScreenshotTheme(
      document.documentElement.getAttribute('data-screenshot-theme') || 'system'
    );
    screenshotThemeButtons.forEach((btn) => {
      btn.addEventListener('click', () => {
        setScreenshotTheme(btn.getAttribute('data-screenshot-theme-btn'));
      });
    });
  }

  // 8. Accessible tab groups + desktop OS auto-detection for Install
  const detectDesktopOsTabId = () => {
    const platform = (
      (navigator.userAgentData && navigator.userAgentData.platform) ||
      navigator.platform ||
      ''
    ).toLowerCase();
    const ua = (navigator.userAgent || '').toLowerCase();

    if (platform.includes('win') || ua.includes('windows')) return 'tab-os-windows';
    if (!ua.includes('android') && (platform.includes('linux') || ua.includes('linux'))) {
      return 'tab-os-linux';
    }
    if (platform.includes('mac') || ua.includes('macintosh') || ua.includes('mac os x')) {
      return 'tab-os-macos';
    }
    return null;
  };

  // Name the visitor's system on the download buttons; phones keep the general label.
  const osName = {
    'tab-os-macos': 'Mac',
    'tab-os-windows': 'Windows',
    'tab-os-linux': 'Linux',
  }[detectDesktopOsTabId()];
  const isPhone =
    /iphone|ipad|android|mobile/i.test(navigator.userAgent) ||
    (osName === 'Mac' && navigator.maxTouchPoints > 1);
  if (osName && !isPhone) {
    $$('[data-download-label]').forEach((el) => {
      el.textContent = `Download for ${osName}`;
    });
  }
  const demoCommand = $('#cmd-mock');
  if (demoCommand && osName === 'Mac') {
    demoCommand.textContent = '/Applications/Vaultkeeper.app/Contents/MacOS/vaultkeeper --mock';
  }

  $$('[data-tab-group]').forEach((group) => {
    const tabs = $$('[role="tab"]', group);

    const activateTab = (tab, moveFocus, animate = true) => {
      const targetId = tab.getAttribute('aria-controls');
      tabs.forEach((t) => {
        const selected = t === tab;
        t.setAttribute('aria-selected', selected ? 'true' : 'false');
        t.setAttribute('tabindex', selected ? '0' : '-1');
        const panelId = t.getAttribute('aria-controls');
        const panel = panelId ? document.getElementById(panelId) : null;
        if (panel) {
          const wasHidden = panel.hidden;
          panel.hidden = panelId !== targetId;
          if (animate && !panel.hidden && wasHidden && !reduceMotion) {
            panel.classList.remove('is-switching');
            void panel.offsetWidth;
            panel.classList.add('is-switching');
          }
        }
      });
      if (moveFocus) tab.focus();
    };

    if (group.getAttribute('data-tab-group') === 'install') {
      const osTabId = detectDesktopOsTabId();
      const osTab = osTabId ? tabs.find((t) => t.id === osTabId) : null;
      if (osTab) activateTab(osTab, false, false);
    }

    tabs.forEach((tab, index) => {
      tab.addEventListener('click', () => activateTab(tab, false));
      tab.addEventListener('keydown', (event) => {
        let nextIndex = null;
        if (event.key === 'ArrowRight') nextIndex = (index + 1) % tabs.length;
        else if (event.key === 'ArrowLeft') nextIndex = (index - 1 + tabs.length) % tabs.length;
        else if (event.key === 'Home') nextIndex = 0;
        else if (event.key === 'End') nextIndex = tabs.length - 1;
        if (nextIndex !== null) {
          event.preventDefault();
          activateTab(tabs[nextIndex], true);
        }
      });
    });
  });

  // 9. Resolve direct GitHub Release asset URLs and latest version tag
  const releaseLinks = $$('a[data-release-asset]');
  const verEl = $('#ver');
  if (releaseLinks.length > 0 || verEl) {
    const cacheKey = 'vaultkeeper:latest-release-v2';
    const applyRelease = (release) => {
      if (!release) return;
      if (verEl && typeof release.tag_name === 'string' && release.tag_name) {
        verEl.textContent = release.tag_name;
      }
      if (!Array.isArray(release.assets)) return;
      releaseLinks.forEach((link) => {
        const suffix = link.getAttribute('data-release-asset');
        const prefix = link.getAttribute('data-release-asset-prefix') || '';
        if (!suffix) return;
        const match = release.assets.find(
          (asset) =>
            typeof asset.name === 'string' &&
            typeof asset.browser_download_url === 'string' &&
            asset.name.startsWith(prefix) &&
            asset.name.endsWith(suffix)
        );
        if (match) {
          link.href = match.browser_download_url;
        }
      });
    };

    let cached = null;
    try {
      const raw = window.sessionStorage.getItem(cacheKey);
      if (raw) cached = JSON.parse(raw);
    } catch (_) {}

    if (cached && Array.isArray(cached.assets)) {
      applyRelease(cached);
    } else if (typeof window.fetch === 'function') {
      window
        .fetch('https://api.github.com/repos/avbel/vaultkeeper/releases/latest', {
          headers: { Accept: 'application/vnd.github+json' },
        })
        .then((res) => (res.ok ? res.json() : null))
        .then((data) => {
          if (!data) return;
          const minimal = {
            tag_name: data.tag_name || '',
            assets: Array.isArray(data.assets)
              ? data.assets.map((a) => ({
                  name: a.name,
                  browser_download_url: a.browser_download_url,
                }))
              : [],
          };
          applyRelease(minimal);
          try {
            window.sessionStorage.setItem(cacheKey, JSON.stringify(minimal));
          } catch (_) {}
        })
        .catch(() => {});
    }
  }

  // 10. Copy-to-clipboard buttons
  const copyText = (text) => {
    if (navigator.clipboard && window.isSecureContext) {
      return navigator.clipboard.writeText(text);
    }
    return new Promise((resolve, reject) => {
      const textarea = document.createElement('textarea');
      textarea.value = text;
      textarea.setAttribute('readonly', '');
      textarea.style.position = 'fixed';
      textarea.style.opacity = '0';
      document.body.appendChild(textarea);
      textarea.select();
      try {
        const ok = document.execCommand('copy');
        document.body.removeChild(textarea);
        if (ok) resolve();
        else reject(new Error('copy failed'));
      } catch (err) {
        document.body.removeChild(textarea);
        reject(err);
      }
    });
  };

  $$('.copy-btn').forEach((btn) => {
    let resetTimer = null;
    btn.addEventListener('click', () => {
      const targetId = btn.getAttribute('data-copy-target');
      const target = targetId ? document.getElementById(targetId) : null;
      if (!target) return;

      copyText(target.textContent.trim())
        .then(() => {
          const copyIcon = btn.querySelector('.icon-copy');
          const checkIcon = btn.querySelector('.icon-check');
          btn.classList.add('is-copied');
          if (copyIcon && checkIcon) {
            copyIcon.hidden = true;
            checkIcon.hidden = false;
          }
          clearTimeout(resetTimer);
          resetTimer = setTimeout(() => {
            btn.classList.remove('is-copied');
            if (copyIcon && checkIcon) {
              copyIcon.hidden = false;
              checkIcon.hidden = true;
            }
          }, 1500);
        })
        .catch(() => {});
    });
  });

  // 11. Expandable crypto donation panel & popovers
  const donateToggle = $('#donate-toggle');
  const donatePanel = $('#donate-panel');
  const donateItems = $$('[data-donate-item]');
  const donateStatus = $('#donate-status');

  const positionDonateMenu = (trigger, menu) => {
    menu.classList.remove('donate-menu--above');
    menu.style.left = '';
    menu.style.maxHeight = '';

    const pad = 16;
    const gap = 8;
    const headerClearance = 76;
    const viewportWidth = document.documentElement.clientWidth || window.innerWidth;
    const viewportHeight = window.innerHeight;
    const triggerRect = trigger.getBoundingClientRect();
    const menuWidth = menu.offsetWidth;
    const menuHeight = menu.offsetHeight;

    const spaceBelow = viewportHeight - pad - triggerRect.bottom - gap;
    const spaceAbove = triggerRect.top - headerClearance - gap;
    const openAbove = spaceBelow < menuHeight && spaceAbove > spaceBelow;

    if (openAbove) menu.classList.add('donate-menu--above');

    const availableHeight = Math.max(140, Math.floor(openAbove ? spaceAbove : spaceBelow));
    if (menuHeight > availableHeight) {
      menu.style.maxHeight = `${availableHeight}px`;
    }

    const parentRect = menu.offsetParent ? menu.offsetParent.getBoundingClientRect() : triggerRect;
    let leftOffset = 0;
    const naturalRight = parentRect.left + menuWidth;
    if (naturalRight > viewportWidth - pad) {
      leftOffset -= naturalRight - (viewportWidth - pad);
    }
    if (parentRect.left + leftOffset < pad) {
      leftOffset += pad - (parentRect.left + leftOffset);
    }
    if (leftOffset !== 0) {
      menu.style.left = `${Math.round(leftOffset)}px`;
    }
  };

  const closeAllDonateMenus = (exceptItem) => {
    donateItems.forEach((item) => {
      if (item === exceptItem) return;
      const trigger = item.querySelector('.donate-trigger');
      const menu = item.querySelector('.donate-menu');
      if (trigger) trigger.setAttribute('aria-expanded', 'false');
      if (menu) menu.hidden = true;
    });
  };

  const setDonatePanelOpen = (open, { scroll = false } = {}) => {
    if (!donateToggle || !donatePanel) return;
    donatePanel.hidden = !open;
    donateToggle.setAttribute('aria-expanded', open ? 'true' : 'false');
    if (open) {
      if (scroll) {
        donatePanel.scrollIntoView({
          behavior: reduceMotion ? 'auto' : 'smooth',
          block: 'nearest',
        });
      }
    } else {
      closeAllDonateMenus(null);
    }
  };

  if (donateToggle && donatePanel) {
    donateToggle.addEventListener('click', () => {
      setDonatePanelOpen(donatePanel.hidden, { scroll: true });
    });

    $$('a[href="#donate"]').forEach((link) => {
      link.addEventListener('click', (event) => {
        event.preventDefault();
        setDonatePanelOpen(true, { scroll: true });
        if (window.location.hash !== '#donate') {
          window.history.replaceState(null, '', '#donate');
        }
      });
    });

    window.addEventListener('hashchange', () => {
      if (window.location.hash === '#donate') {
        setDonatePanelOpen(true, { scroll: true });
      }
    });

    if (window.location.hash === '#donate') {
      setDonatePanelOpen(true, { scroll: true });
    }
  }

  donateItems.forEach((item) => {
    const trigger = item.querySelector('.donate-trigger');
    const menu = item.querySelector('.donate-menu');
    if (!trigger || !menu) return;

    const options = $$('.donate-option', menu);

    trigger.addEventListener('click', () => {
      const willOpen = menu.hidden;
      closeAllDonateMenus(willOpen ? item : null);
      if (willOpen) {
        menu.hidden = false;
        trigger.setAttribute('aria-expanded', 'true');
        positionDonateMenu(trigger, menu);
      } else {
        menu.hidden = true;
        trigger.setAttribute('aria-expanded', 'false');
      }
    });

    trigger.addEventListener('keydown', (event) => {
      if (event.key === 'ArrowDown' && !menu.hidden && options.length > 0) {
        event.preventDefault();
        options[0].focus();
      }
    });

    options.forEach((option, index) => {
      let resetTimer = null;
      option.addEventListener('click', () => {
        const address = option.getAttribute('data-copy-address');
        if (!address) return;
        const label = option.getAttribute('data-copy-label') || 'Donation';

        copyText(address)
          .then(() => {
            const copyIcon = option.querySelector('.icon-copy');
            const checkIcon = option.querySelector('.icon-check');
            const statusText = option.querySelector('.donate-option__status');
            option.classList.add('is-copied');
            if (copyIcon && checkIcon) {
              copyIcon.hidden = true;
              checkIcon.hidden = false;
            }
            if (statusText) statusText.textContent = 'Copied';
            if (donateStatus) {
              donateStatus.textContent = `Copied ${label} address to clipboard`;
            }
            clearTimeout(resetTimer);
            resetTimer = setTimeout(() => {
              option.classList.remove('is-copied');
              if (copyIcon && checkIcon) {
                copyIcon.hidden = false;
                checkIcon.hidden = true;
              }
              if (statusText) statusText.textContent = 'Copy';
            }, 1800);
          })
          .catch(() => {});
      });

      option.addEventListener('keydown', (event) => {
        if (event.key === 'ArrowDown') {
          event.preventDefault();
          options[(index + 1) % options.length].focus();
        } else if (event.key === 'ArrowUp') {
          event.preventDefault();
          options[(index - 1 + options.length) % options.length].focus();
        }
      });
    });
  });

  document.addEventListener('click', (event) => {
    if (!event.target.closest('[data-donate-item]')) {
      closeAllDonateMenus(null);
    }
  });

  document.addEventListener('keydown', (event) => {
    if (event.key !== 'Escape') return;
    const openItem = donateItems.find((item) => {
      const menu = item.querySelector('.donate-menu');
      return menu && !menu.hidden;
    });
    if (openItem) {
      const trigger = openItem.querySelector('.donate-trigger');
      closeAllDonateMenus(null);
      if (trigger) trigger.focus();
      return;
    }
    if (
      donateToggle &&
      donatePanel &&
      !donatePanel.hidden &&
      (donatePanel.contains(document.activeElement) || document.activeElement === donateToggle)
    ) {
      setDonatePanelOpen(false);
      donateToggle.focus();
    }
  });

  window.addEventListener('resize', () => {
    donateItems.forEach((item) => {
      const trigger = item.querySelector('.donate-trigger');
      const menu = item.querySelector('.donate-menu');
      if (trigger && menu && !menu.hidden) {
        positionDonateMenu(trigger, menu);
      }
    });
  });
})();
