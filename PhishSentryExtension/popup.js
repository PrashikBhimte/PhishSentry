document.addEventListener('DOMContentLoaded', () => {
  chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
    if (!tabs || tabs.length === 0) return;

    const tab = tabs[0];
    const tabId = tab.id;
    const urlElement = document.getElementById('url');
    const statusElement = document.getElementById('status');
    const t1Element = document.getElementById('tier1-score');
    const t3Element = document.getElementById('tier3-score');
    const domainAgeEl = document.getElementById('domain-age');
    const certAgeEl = document.getElementById('cert-age');

    if (tab.url && (tab.url.startsWith('http') || tab.url.startsWith('https'))) {
      urlElement.textContent = new URL(tab.url).hostname;
    } else {
      urlElement.textContent = "N/A (Local Page)";
      statusElement.textContent = "Idle";
      return;
    }

    chrome.storage.local.get([tabId.toString()], (result) => {
      const data = result[tabId.toString()];

      if (!data) {
        statusElement.textContent = "Analyzing...";
        statusElement.className = "checking";
        return;
      }

      t1Element.textContent = data.tier1Score ? `URL Score: ${(data.tier1Score * 100).toFixed(0)}%` : 'URL: N/A';
      t3Element.textContent = data.tier3Score ? `Text Score: ${(data.tier3Score * 100).toFixed(0)}%` : 'Text: Not Analyzed';
      domainAgeEl.textContent = data.domainAge ? `Domain Age: ${data.domainAge} days` : 'Domain Age: N/A';
      certAgeEl.textContent = data.certAge ? `Cert. Age: ${data.certAge} days` : 'Cert. Age: N/A';

      switch (data.status) {
        case "safe":
          statusElement.textContent = "Site is Safe";
          statusElement.className = "safe";
          break;
        case "phishing":
          statusElement.textContent = "Phishing Site!";
          statusElement.className = "phishing";
          break;
        case "checking":
          statusElement.textContent = "Analyzing Page...";
          statusElement.className = "checking";
          break;
        case "api_error":
          statusElement.textContent = "Analysis Failed";
          statusElement.className = "phishing";
          t1Element.textContent = "Could not connect to backend API."
          break;
        default:
          statusElement.textContent = "Loading...";
      }
    });
  });
});