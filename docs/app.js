(() => {
  'use strict';

  // Hero Light/Dark screenshot toggle
  const heroImg = document.getElementById('hero-preview-img');
  const heroThemeButtons = document.querySelectorAll('.segmented__btn[data-hero-theme]');
  const heroSources = {
    light: {
      src: 'screenshots/manager-light.png',
      alt: 'Vaultkeeper Manager window in light theme showing folders, item list, and card details',
    },
    dark: {
      src: 'screenshots/manager-dark.png',
      alt: 'Vaultkeeper Manager window in dark theme showing folders, item list, and card details',
    },
  };

  heroThemeButtons.forEach((btn) => {
    btn.addEventListener('click', () => {
      const mode = btn.getAttribute('data-hero-theme');
      const next = heroSources[mode] || heroSources.light;
      if (heroImg) {
        heroImg.src = next.src;
        heroImg.alt = next.alt;
      }
      heroThemeButtons.forEach((b) => {
        const active = b === btn;
        b.setAttribute('aria-pressed', active ? 'true' : 'false');
        b.classList.toggle('is-active', active);
      });
    });
  });

  // Accessible tab groups (click + arrow/home/end keyboard navigation)
  document.querySelectorAll('[data-tab-group]').forEach((group) => {
    const tabs = Array.from(group.querySelectorAll('[role="tab"]'));

    const activateTab = (tab, moveFocus) => {
      const targetId = tab.getAttribute('aria-controls');
      tabs.forEach((t) => {
        const selected = t === tab;
        t.setAttribute('aria-selected', selected ? 'true' : 'false');
        t.setAttribute('tabindex', selected ? '0' : '-1');
        const panelId = t.getAttribute('aria-controls');
        const panel = panelId ? document.getElementById(panelId) : null;
        if (panel) {
          panel.hidden = panelId !== targetId;
        }
      });
      if (moveFocus) {
        tab.focus();
      }
    };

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
})();
