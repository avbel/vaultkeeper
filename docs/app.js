(() => {
  'use strict';

  const reducedMotionQuery = window.matchMedia('(prefers-reduced-motion: reduce)');

  // Glide ambient warm orange orb from Hero top-left to Architecture upper-right on scroll,
  // then let it scroll naturally with Architecture when continuing down (and reverse on scroll up)
  const mainEl = document.querySelector('.main-content');
  const heroSection = document.querySelector('.section--hero');
  const archSection = document.getElementById('architecture');
  const warmOrb = document.querySelector('.ambient-warm-orb');

  if (mainEl && heroSection && archSection && warmOrb) {
    let metrics = null;
    let rafId = null;

    const measureOrbTrack = () => {
      const mainWidth = mainEl.clientWidth || window.innerWidth;
      const heroHeight = heroSection.offsetHeight || 600;
      const archPaddingTop = parseFloat(window.getComputedStyle(archSection).paddingTop) || 96;
      const archDocTop = archSection.getBoundingClientRect().top + window.scrollY;

      const startX = Math.max(mainWidth * 0.18, mainWidth / 2 - 420);
      const startY = Math.min(200, heroHeight * 0.24);
      const endX = Math.min(mainWidth * 0.82, mainWidth / 2 + 400);
      const endY = archSection.offsetTop + archPaddingTop + 56;
      const scrollStop = Math.max(1, archDocTop - 84);

      metrics = { startX, startY, endX, endY, scrollStop };
    };

    const updateWarmOrb = () => {
      rafId = null;
      if (!metrics) measureOrbTrack();
      const { startX, startY, endX, endY, scrollStop } = metrics;

      if (reducedMotionQuery.matches) {
        warmOrb.style.setProperty('--orb-x', `${startX.toFixed(1)}px`);
        warmOrb.style.setProperty('--orb-y', `${startY.toFixed(1)}px`);
        return;
      }

      const t = Math.min(1, Math.max(0, window.scrollY / scrollStop));
      const easeX = t * t * (3 - 2 * t);
      const x = startX + (endX - startX) * easeX;
      const y = startY + (endY - startY) * t;

      warmOrb.style.setProperty('--orb-x', `${x.toFixed(1)}px`);
      warmOrb.style.setProperty('--orb-y', `${y.toFixed(1)}px`);
    };

    const scheduleOrbUpdate = () => {
      if (rafId === null) {
        rafId = window.requestAnimationFrame(updateWarmOrb);
      }
    };

    measureOrbTrack();
    updateWarmOrb();

    window.addEventListener('scroll', scheduleOrbUpdate, { passive: true });
    window.addEventListener('resize', () => {
      measureOrbTrack();
      scheduleOrbUpdate();
    });
    window.addEventListener('load', () => {
      measureOrbTrack();
      updateWarmOrb();
    });
  }

  // Global screenshot theme switchers (System | Light | Dark), default: System
  const screenshotThemeButtons = Array.from(
    document.querySelectorAll('[data-screenshot-theme-btn]')
  );

  const setScreenshotTheme = (mode) => {
    const normalized = mode === 'light' || mode === 'dark' ? mode : 'system';
    document.documentElement.setAttribute('data-screenshot-theme', normalized);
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

  // Progressive scroll-reveal for sections and cards
  const revealElements = Array.from(document.querySelectorAll('[data-reveal]'));
  if (revealElements.length > 0) {
    if (reducedMotionQuery.matches || !('IntersectionObserver' in window)) {
      revealElements.forEach((el) => el.classList.add('is-visible'));
    } else {
      const revealObserver = new IntersectionObserver(
        (entries, observer) => {
          entries.forEach((entry) => {
            if (entry.isIntersecting) {
              entry.target.classList.add('is-visible');
              observer.unobserve(entry.target);
            }
          });
        },
        {
          threshold: 0.08,
          rootMargin: '0px 0px -32px 0px',
        }
      );

      revealElements.forEach((el) => revealObserver.observe(el));
    }
  }

  // Detect desktop OS to pre-select the matching Install tab
  const detectDesktopOsTabId = () => {
    const platform = (
      (navigator.userAgentData && navigator.userAgentData.platform) ||
      navigator.platform ||
      ''
    ).toLowerCase();
    const ua = (navigator.userAgent || '').toLowerCase();

    if (platform.includes('win') || ua.includes('windows')) {
      return 'tab-os-windows';
    }
    if (
      !ua.includes('android') &&
      (platform.includes('linux') || ua.includes('linux'))
    ) {
      return 'tab-os-linux';
    }
    if (platform.includes('mac') || ua.includes('macintosh') || ua.includes('mac os x')) {
      return 'tab-os-macos';
    }
    return null;
  };

  // Accessible tab groups (click + arrow/home/end keyboard navigation + subtle transition)
  document.querySelectorAll('[data-tab-group]').forEach((group) => {
    const tabs = Array.from(group.querySelectorAll('[role="tab"]'));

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
          if (animate && !panel.hidden && wasHidden && !reducedMotionQuery.matches) {
            panel.classList.remove('is-switching');
            void panel.offsetWidth;
            panel.classList.add('is-switching');
          }
        }
      });
      if (moveFocus) {
        tab.focus();
      }
    };

    if (group.getAttribute('data-tab-group') === 'install') {
      const osTabId = detectDesktopOsTabId();
      const osTab = osTabId ? tabs.find((t) => t.id === osTabId) : null;
      if (osTab) {
        activateTab(osTab, false, false);
      }
    }

    tabs.forEach((tab, index) => {
      tab.addEventListener('click', () => activateTab(tab, false));
      tab.addEventListener('keydown', (event) => {
        let nextIndex = null;
        if (event.key === 'ArrowRight') {
          nextIndex = (index + 1) % tabs.length;
        } else if (event.key === 'ArrowLeft') {
          nextIndex = (index - 1 + tabs.length) % tabs.length;
        } else if (event.key === 'Home') {
          nextIndex = 0;
        } else if (event.key === 'End') {
          nextIndex = tabs.length - 1;
        }
        if (nextIndex !== null) {
          event.preventDefault();
          activateTab(tabs[nextIndex], true);
        }
      });
    });
  });

  // Resolve direct download URLs from the latest GitHub Release (with session cache)
  const releaseLinks = Array.from(document.querySelectorAll('a[data-release-asset]'));
  if (releaseLinks.length > 0) {
    const cacheKey = 'vaultkeeper:latest-release-assets';
    const applyReleaseAssets = (assets) => {
      if (!Array.isArray(assets)) return;
      releaseLinks.forEach((link) => {
        const suffix = link.getAttribute('data-release-asset');
        const prefix = link.getAttribute('data-release-asset-prefix') || '';
        if (!suffix) return;
        const match = assets.find(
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
      applyReleaseAssets(cached.assets);
    } else if (typeof window.fetch === 'function') {
      window
        .fetch('https://api.github.com/repos/avbel/vaultkeeper/releases/latest', {
          headers: { Accept: 'application/vnd.github+json' },
        })
        .then((res) => (res.ok ? res.json() : null))
        .then((data) => {
          if (!data || !Array.isArray(data.assets)) return;
          applyReleaseAssets(data.assets);
          try {
            const minimal = data.assets.map((a) => ({
              name: a.name,
              browser_download_url: a.browser_download_url,
            }));
            window.sessionStorage.setItem(cacheKey, JSON.stringify({ assets: minimal }));
          } catch (_) {}
        })
        .catch(() => {});
    }
  }

  // Copy-to-clipboard buttons with fallback for non-secure contexts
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

  document.querySelectorAll('.copy-btn').forEach((btn) => {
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

  // Expandable crypto donation menus
  const donateToggle = document.getElementById('donate-toggle');
  const donatePanel = document.getElementById('donate-panel');
  const donateItems = Array.from(document.querySelectorAll('[data-donate-item]'));
  const donateStatus = document.getElementById('donate-status');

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

    if (openAbove) {
      menu.classList.add('donate-menu--above');
    }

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
          behavior: reducedMotionQuery.matches ? 'auto' : 'smooth',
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

    document.querySelectorAll('a[href="#donate"]').forEach((link) => {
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

    const options = Array.from(menu.querySelectorAll('.donate-option'));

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
            if (statusText) {
              statusText.textContent = 'Copied';
            }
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
              if (statusText) {
                statusText.textContent = 'Copy';
              }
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
