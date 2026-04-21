chrome.runtime.onInstalled.addListener(() => {
    // Optionally open options page on install if no fingerprint is set
    chrome.storage.local.get(['fingerprint'], (result) => {
        if (!result.fingerprint) {
            chrome.runtime.openOptionsPage();
        }
    });
});

// Since the interceptor and UI run in the main webpage context,
// they can't directly access chrome.storage.
// We use content.js as a relay between the interceptor (in page) and background.js.
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
    if (message.type === 'GET_FINGERPRINT') {
        chrome.storage.local.get(['fingerprint'], (result) => {
            sendResponse(result.fingerprint || null);
        });
        return true; // Indicates async response
    }
});
