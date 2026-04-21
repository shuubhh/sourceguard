// content.js - runs in isolated world, acts as bridge

// 1. Fetch the fingerprint from storage via background script
chrome.runtime.sendMessage({ type: 'GET_FINGERPRINT' }, (fingerprint) => {
    if (!fingerprint) {
        console.log(" PromptGuard: No fingerprint found. Not scanning.");
        return;
    }

    // 2. Pass the fingerprint to the page via a secure channel (before injecting interceptor)
    // We'll dispatch a custom event that the interceptor will listen for to get config.
    const relayFingerprint = () => {
        window.dispatchEvent(new CustomEvent('PG_SEND_FINGERPRINT', {
            detail: JSON.stringify(fingerprint)
        }));
    };
    window.addEventListener('PG_REQUEST_FINGERPRINT', relayFingerprint);

    // 3. Inject the interceptor into the MAIN world
    const script = document.createElement('script');
    script.src = chrome.runtime.getURL('interceptor.js');
    (document.head || document.documentElement).appendChild(script);

    // 4. Inject UI Script and CSS
    const link = document.createElement('link');
    link.rel = 'stylesheet';
    link.type = 'text/css';
    link.href = chrome.runtime.getURL('ui.css');
    (document.head || document.documentElement).appendChild(link);

    // Inject UI html and logic
    fetch(chrome.runtime.getURL('ui.html'))
        .then(response => response.text())
        .then(html => {
            const container = document.createElement('div');
            container.innerHTML = html;
            document.documentElement.appendChild(container);

            const uiScript = document.createElement('script');
            uiScript.src = chrome.runtime.getURL('ui.js');
            (document.head || document.documentElement).appendChild(uiScript);
        });
        
    // Listen for redaction requests from the UI injected script and relay them back to interceptor
    window.addEventListener('PG_PROCEED_REQUEST', (e) => {});
});
