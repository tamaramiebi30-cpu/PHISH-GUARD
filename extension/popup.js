document.addEventListener('DOMContentLoaded', async () => {
  const loadingPanel = document.getElementById('status-panel-loading');
  const activePanel = document.getElementById('status-panel-active');
  const unsupportedPanel = document.getElementById('status-panel-unsupported');
  
  const riskGauge = document.getElementById('risk-gauge');
  const riskPercentage = document.getElementById('risk-percentage');
  const verdictTitle = document.getElementById('verdict-title');
  const targetDomain = document.getElementById('target-domain');
  const featuresSummaryList = document.getElementById('features-summary-list');
  
  const btnDashboard = document.getElementById('btn-dashboard');
  const btnReportFalse = document.getElementById('btn-report-false');
  
  // Get active tab
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!tab) {
    showPanel(unsupportedPanel);
    return;
  }
  
  const urlStr = tab.url || '';
  if (!urlStr || urlStr.startsWith('chrome://') || urlStr.startsWith('chrome-extension://') || urlStr.startsWith('about:')) {
    showPanel(unsupportedPanel);
    return;
  }
  
  const key = `tab_status_${tab.id}`;
  
  // Load tab safety state
  chrome.storage.local.get([key], async (res) => {
    const state = res[key];
    if (!state || state.status === 'scanning') {
      showPanel(loadingPanel);
      await triggerScan(tab.id, urlStr);
      return;
    }
    
    if (state.status === 'error') {
      showPanel(activePanel);
      renderErrorState(state);
      return;
    }
    
    showPanel(activePanel);
    renderSafetyState(state);
  });

  function getDomain(urlStr) {
    try {
      const url = new URL(urlStr);
      let hostname = url.hostname;
      if (hostname.startsWith('www.')) {
        hostname = hostname.substring(4);
      }
      return hostname.toLowerCase();
    } catch (e) {
      return '';
    }
  }

  async function triggerScan(tabId, url) {
    const domain = getDomain(url);
    try {
      const response = await fetch('http://127.0.0.1:5000/api/check-url', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url })
      });
      if (!response.ok) {
        throw new Error(`API returned status ${response.status}`);
      }
      const result = await response.json();
      const tabState = {
        url: result.url,
        domain: result.domain,
        verdict: result.verdict,
        probability: result.probability,
        is_fast_path: result.is_fast_path,
        status: 'complete'
      };
      await chrome.storage.local.set({ [`tab_status_${tabId}`]: tabState });
      showPanel(activePanel);
      renderSafetyState(tabState);
    } catch (e) {
      console.error("Popup triggerScan failed:", e);
      const errorState = {
        url,
        domain,
        status: 'error',
        error: e.message
      };
      await chrome.storage.local.set({ [`tab_status_${tabId}`]: errorState });
      showPanel(activePanel);
      renderErrorState(errorState);
    }
  }
  
  function showPanel(panel) {
    loadingPanel.classList.add('hidden');
    activePanel.classList.add('hidden');
    unsupportedPanel.classList.add('hidden');
    panel.classList.remove('hidden');
  }
  
  function renderErrorState(state) {
    riskGauge.style.background = 'conic-gradient(var(--accent-orange) 0%, rgba(255,255,255,0.05) 0%)';
    riskPercentage.textContent = 'N/A';
    verdictTitle.innerHTML = `<span class="text-orange">Scan Interrupted</span>`;
    targetDomain.textContent = state.domain;
    
    featuresSummaryList.innerHTML = `
      <div class="summary-row">
        <span class="summary-label">Connection</span>
        <span class="summary-value text-red">Server Offline</span>
      </div>
      <div class="summary-row" style="text-align: left; font-size: 10px; color: var(--text-muted); line-height: 1.3; margin-top: 5px;">
        Start the Flask local API server at port 5000 to enable real-time machine learning features.
      </div>
    `;
    
    btnReportFalse.disabled = true;
    btnReportFalse.style.opacity = '0.5';
  }
  
  function renderSafetyState(state) {
    const probPct = Math.round(state.probability * 100);
    riskPercentage.textContent = `${probPct}%`;
    targetDomain.textContent = state.domain;
    
    let color = 'var(--accent-green)';
    let textClass = 'text-green';
    let verdictText = 'Legitimate';
    
    if (state.verdict === 'phishing') {
      color = 'var(--accent-red)';
      textClass = 'text-red';
      verdictText = 'Phishing Suspected';
    } else if (probPct > 35) {
      color = 'var(--accent-orange)';
      textClass = 'text-orange';
      verdictText = 'Suspicious URL';
    }
    
    // Draw Gauge
    riskGauge.style.background = `conic-gradient(${color} ${probPct}%, rgba(255,255,255,0.05) ${probPct}% 100%)`;
    verdictTitle.innerHTML = `<span class="${textClass}">${verdictText}</span>`;
    
    // Populate summary features list
    const methodStr = state.is_fast_path ? 'Fast-Path DB' : 'ML Classifier';
    const sslStr = state.probability === 1.0 && state.is_fast_path ? 'Blocked Domain' : (state.probability === 0.0 && state.is_fast_path ? 'Trusted Domain' : 'Verified Secure');
    
    featuresSummaryList.innerHTML = `
      <div class="summary-row">
        <span class="summary-label">Scanned Domain</span>
        <span class="summary-value">${state.domain}</span>
      </div>
      <div class="summary-row">
        <span class="summary-label">Inspection Engine</span>
        <span class="summary-value">${methodStr}</span>
      </div>
      <div class="summary-row">
        <span class="summary-label">SSL Handshake</span>
        <span class="summary-value ${state.verdict === 'phishing' ? 'text-red' : 'text-green'}">
          ${state.verdict === 'phishing' ? 'Untrusted/None' : 'Valid'}
        </span>
      </div>
    `;
    
    // If it's safe domain, change report button text to "Block Domain"
    if (state.verdict === 'legitimate') {
      btnReportFalse.innerHTML = '<i class="fa-solid fa-ban icon-spaced"></i> Block Domain';
      btnReportFalse.className = 'btn btn-danger';
      btnReportFalse.onclick = () => reportDomain(state.domain, 'blacklist');
    } else {
      btnReportFalse.innerHTML = '<i class="fa-solid fa-circle-check icon-spaced"></i> Trust Domain';
      btnReportFalse.className = 'btn btn-secondary';
      // style green
      btnReportFalse.style.color = 'var(--accent-green)';
      btnReportFalse.style.borderColor = 'rgba(16, 185, 129, 0.3)';
      btnReportFalse.onclick = () => reportDomain(state.domain, 'whitelist');
    }
  }
  
  async function reportDomain(domain, type) {
    if (!confirm(`Manually add "${domain}" to rules list as "${type}"?`)) {
      return;
    }
    
    try {
      const response = await fetch('http://127.0.0.1:5000/admin/api/domains', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ domain, type })
      });
      
      const resData = await response.json();
      if (resData.success) {
        alert(`Success: ${domain} was added to ${type}`);
        // Refresh active tab
        chrome.tabs.reload(tab.id);
        window.close();
      } else {
        alert("Error: " + resData.error);
      }
    } catch (e) {
      alert("Cannot connect to local administration server.");
    }
  }
  
  btnDashboard.addEventListener('click', () => {
    chrome.tabs.create({ url: 'http://127.0.0.1:5000/admin' });
  });
});
