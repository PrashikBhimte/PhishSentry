const API_URL = "http://127.0.0.1:8000";

chrome.tabs.onUpdated.addListener(async (tabId, changeInfo, tab) => {
  if (changeInfo.status === 'complete' && tab.url && (tab.url.startsWith('http://') || tab.url.startsWith('https://'))) {

    if (tab.url.includes("127.0.0.1")) {
      return;
    }

    console.log(`PhishSentry: Checking URL: ${tab.url}`);

    chrome.storage.local.set({[tabId]: {url: tab.url, status: "checking", tier1Score: 0}});

    try {
      const tier1Response = await fetch(`${API_URL}/analyze-url`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url: tab.url })
      });
      const tier1Result = await tier1Response.json();

      console.log('Tier 1 Result:', tier1Result);

      chrome.storage.local.set({[tabId]: {url: tab.url, status: "checking", tier1Score: tier1Result.score, domainAge: tier1Result.domain_age, certAge: tier1Result.cert_age}});

      if (tier1Result.is_suspicious) {
        console.log("Tier 1: Suspicious. Escalating to Tier 3.");

        const text = await getPageText(tabId);

        if (!text) {
          console.log("Tier 3: Could not get page text.");
          return;
        }

        const tier3Response = await fetch(`${API_URL}/analyze-text`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ text: text })
        });
        const tier3Result = await tier3Response.json();

        console.log('Tier 3 Result:', tier3Result);

        chrome.storage.local.set({
          [tabId]: {
            url: tab.url,
            status: tier3Result.is_phishing ? "phishing" : "safe",
            tier1Score: tier1Result.score,
            tier3Score: tier3Result.score,
            domainAge: tier1Result.domain_age,
            certAge: tier1Result.cert_age
          }
        });

        if (tier3Result.is_phishing) {
          console.log("Tier 3: PHISHING DETECTED! Blocking page.");
          chrome.tabs.update(tabId, {
            url: chrome.runtime.getURL(`phishing_warning.html?site=${encodeURIComponent(tab.url)}`)
          });
        }

      } else {
        console.log("Tier 1: Safe.");
        chrome.storage.local.set({
          [tabId]: {
            url: tab.url,
            status: "safe",
            tier1Score: tier1Result.score,
            domainAge: tier1Result.domain_age,
            certAge: tier1Result.cert_age
          }
        });
      }

    } catch (error) {
      console.error("PhishSentry Error:", error);
      chrome.storage.local.set({[tabId]: {url: tab.url, status: "api_error"}});
    }
  }
});

async function getPageText(tabId) {
  try {
    const results = await chrome.scripting.executeScript({
      target: { tabId: tabId },
      files: ['content.js']
    });
    if (results && results.length > 0) {
      return results[0].result;
    }
  } catch (error) {
    console.error("Error injecting script:", error.message);
    return null;
  }
}

chrome.tabs.onRemoved.addListener((tabId) => {
  chrome.storage.local.remove(tabId.toString());
});