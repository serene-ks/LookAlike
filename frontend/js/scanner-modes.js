function switchScannerMode(mode) {
    const panels = ['url', 'email', 'visual'];
    panels.forEach(p => {
      const el = document.getElementById('mode-panel-' + p);
      const btn = document.getElementById('tab-btn-' + p);
      if (p === mode) {
        el.classList.remove('hidden');
        btn.classList.add('bg-blue-600', 'text-white', 'shadow-sm');
        btn.classList.remove('text-slate-600', 'hover:text-slate-900', 'hover:bg-[#ECE6DC]');
      } else {
        el.classList.add('hidden');
        btn.classList.remove('bg-blue-600', 'text-white', 'shadow-sm');
        btn.classList.add('text-slate-600', 'hover:text-slate-900', 'hover:bg-[#ECE6DC]');
      }
    });
  }

  function confirmPhishingAction() {
    alert('Target verified as active malicious phishing vector. IOC added to global blacklist and domain sinkhole rules propagated to endpoint agents.');
  }
