const API_URL = 'http://127.0.0.1:5000/api/check-url';
const BYPASS_LIST_KEY = 'phishguard_bypassed_domains';

// Keep bypassed domains in local storage state
async function getBypassedDomains() {
  return new Promise((resolve) => {
    chrome.storage.local.get([BYPASS_LIST_KEY], (result) => {
      resolve(result[BYPASS_LIST_KEY] || []);
    });
  });
}

async function addBypassedDomain(domain) {
  const current = await getBypassedDomains();
  if (!current.includes(domain)) {
    current.push(domain);
    await new Promise((resolve) => {
      chrome.storage.local.set({ [BYPASS_LIST_KEY]: current }, resolve);
    });
  }
}

// Clean up standard domains from URL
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

// Listen for navigation events
chrome.webNavigation.onCommitted.addListener(async (details) => {
  // Only intercept main frame navigation
  if (details.frameId !== 0) return;
  
  const url = details.url;
  if (!url || url.startsWith('chrome://') || url.startsWith('chrome-extension://') || url.startsWith('about:')) {
    return;
  }
  
  const domain = getDomain(url);
  if (!domain) return;
  
  // Check if domain is in temporary bypass list
  const bypassed = await getBypassedDomains();
  if (bypassed.includes(domain)) {
    console.log(`[PhishGuard] Domain ${domain} bypassed by user config.`);
    // Cache safe state so popup can show bypassed info
    chrome.storage.local.set({
      [`tab_status_${details.tabId}`]: {
        url,
        domain,
        verdict: 'legitimate',
        probability: 0.0,
        bypassed: true,
        message: "User bypassed this site warning."
      }
    });
    return;
  }
  
  console.log(`[PhishGuard] Scanning URL: ${url}`);
  
  // Put tab into scanning state
  chrome.storage.local.set({
    [`tab_status_${details.tabId}`]: {
      url,
      domain,
      status: 'scanning'
    }
  });

  try {
    const response = await fetch(API_URL, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url })
    });
    
    if (!response.ok) {
      throw new Error(`API returned status ${response.status}`);
    }
    
    const result = await response.json();
    console.log(`[PhishGuard] Scan Result:`, result);
    
    // Save result to local storage for the popup
    const tabState = {
      url: result.url,
      domain: result.domain,
      verdict: result.verdict,
      probability: result.probability,
      is_fast_path: result.is_fast_path,
      status: 'complete'
    };
    
    await chrome.storage.local.set({ [`tab_status_${details.tabId}`]: tabState });
    
    // If flagged as phishing, inject blocking banner
    if (result.verdict === 'phishing') {
      console.log(`[PhishGuard] WARNING: Phishing detected! Injecting blocking screen...`);
      
      // Inject CSS and JS files dynamically
      chrome.scripting.executeScript({
        target: { tabId: details.tabId },
        func: injectBlockingScreen,
        args: [result.domain, Math.round(result.probability * 100)]
      });
    }
  } catch (error) {
    console.error(`[PhishGuard] Error connecting to API:`, error);
    // Set status to error but let user proceed
    chrome.storage.local.set({
      [`tab_status_${details.tabId}`]: {
        url,
        domain,
        status: 'error',
        error: error.message
      }
    });
  }
});

// Listener for runtime messages from injected script or popup
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message.action === 'bypass_warning') {
    const domain = message.domain;
    if (domain) {
      addBypassedDomain(domain).then(() => {
        // Reload tab to proceed
        if (sender.tab && sender.tab.id) {
          chrome.tabs.reload(sender.tab.id);
        }
        sendResponse({ success: true });
      });
      return true; // Keep channel open for async response
    }
  }
});

// Clean up tab status when tab is closed
chrome.tabs.onRemoved.addListener((tabId) => {
  chrome.storage.local.remove([`tab_status_${tabId}`]);
});

// Function injected into the tab to show the blocker overlay
function injectBlockingScreen(domain, riskPercentage) {
  // Prevent duplicate insertion
  if (document.getElementById('phishguard-blocker-overlay')) return;
  
  // Disable normal body scroll
  document.body.style.overflow = 'hidden';
  
  const container = document.createElement('div');
  container.id = 'phishguard-blocker-overlay';
  container.style.position = 'fixed';
  container.style.top = '0';
  container.style.left = '0';
  container.style.width = '100vw';
  container.style.height = '100vh';
  container.style.backgroundColor = '#0b0c16';
  container.style.backgroundImage = 'radial-gradient(circle, #2a0b12 0%, #0b0c16 80%)';
  container.style.color = '#f3f4f6';
  container.style.zIndex = '9999999';
  container.style.display = 'flex';
  container.style.flexDirection = 'column';
  container.style.alignItems = 'center';
  container.style.justifyContent = 'center';
  container.style.fontFamily = "-apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, 'Helvetica Neue', Arial, sans-serif";
  container.style.padding = '20px';
  container.style.boxSizing = 'border-box';
  
  container.innerHTML = `
    <div style="max-width: 600px; width: 100%; background: rgba(26, 32, 58, 0.45); border: 1px solid rgba(239, 68, 68, 0.3); border-radius: 16px; padding: 40px; text-align: center; backdrop-filter: blur(15px); box-shadow: 0 20px 40px rgba(0,0,0,0.5), 0 0 30px rgba(239, 68, 68, 0.15);">
      <div style="font-size: 80px; color: #ef4444; margin-bottom: 20px; filter: drop-shadow(0 0 15px rgba(239,68,68,0.4));">
        ⚠️
      </div>
      <h1 style="font-size: 28px; font-weight: 700; margin-bottom: 15px; letter-spacing: -0.02em;">Deceptive Website Ahead</h1>
      <p style="font-size: 15px; color: #9ca3af; line-height: 1.6; margin-bottom: 30px;">
        PhishGuard has flagged <strong style="color: #f3f4f6;">${domain}</strong> as a suspected phishing site. Attackers on this site may attempt to trick you into revealing personal information like passwords, emails, or credit card details.
      </p>
      
      <div style="background: rgba(239, 68, 68, 0.1); border: 1px solid rgba(239, 68, 68, 0.2); border-radius: 8px; padding: 15px; margin-bottom: 35px; display: inline-flex; align-items: center; gap: 15px;">
        <span style="font-size: 24px;">📊</span>
        <div style="text-align: left;">
          <div style="font-size: 12px; color: #9ca3af; font-weight: 600; text-transform: uppercase; letter-spacing: 0.05em;">Risk Confidence Rating</div>
          <div style="font-size: 18px; font-weight: 700; color: #ef4444;">${riskPercentage}% Phishing Match</div>
        </div>
      </div>
      
      <div style="display: flex; gap: 15px; justify-content: center;">
        <button id="pg-btn-back" style="background: #3b82f6; color: white; border: none; font-size: 15px; font-weight: 600; padding: 12px 28px; border-radius: 8px; cursor: pointer; box-shadow: 0 4px 12px rgba(59, 130, 246, 0.3); transition: all 0.2s;">
          Back to Safety
        </button>
        <button id="pg-btn-bypass" style="background: transparent; color: #9ca3af; border: 1px solid rgba(255,255,255,0.1); font-size: 14px; font-weight: 500; padding: 12px 20px; border-radius: 8px; cursor: pointer; transition: all 0.2s;">
          Proceed Anyway (Unsafe)
        </button>
      </div>
    </div>
  `;
  
  document.documentElement.appendChild(container);
  
  // Back to Safety logic (navigates to historical page or google)
  document.getElementById('pg-btn-back').addEventListener('click', () => {
    window.history.back();
    setTimeout(() => {
      // If history back didn't do anything (e.g., opened in a new tab)
      window.close();
      // fallback
      window.location.href = 'https://google.com';
    }, 150);
  });
  
  // Proceed Anyway logic (notifies background service worker to whitelist)
  document.getElementById('pg-btn-bypass').addEventListener('click', () => {
    if (confirm("Are you sure you want to bypass this protection? This website could steal your credentials.")) {
      chrome.runtime.sendMessage({ action: 'bypass_warning', domain });
    }
  });
}
