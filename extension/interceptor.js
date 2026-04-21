// interceptor.js - injected into MAIN world
(function() {
    let fingerprint = null;
    let pendingRequests = new Map();
    let requestIdCounter = 0;

    // We copy the regexes from scanner.py so we can match real secrets dynamically
    // even though fingerprint.json only has hashes.
    const SECRET_PATTERNS = {
        "aws_access_key": /\bAKIA[0-9A-Z]{16}\b/g,
        "aws_secret_key": /aws.{0,20}secret.{0,20}['"][0-9a-zA-Z/+]{40}['"]/gi,
        "github_token": /\bghp_[a-zA-Z0-9]{36}\b/g,
        "gitlab_token": /\bglpat-[a-zA-Z0-9\-]{20}\b/g,
        "stripe_secret": /\bsk_live_[a-zA-Z0-9]{24,}\b/g,
        "db_connection_string": /(mongodb|postgresql|postgres|mysql|redis|mssql|sqlserver):\/\/[^\s'"]{10,}/gi,
        "generic_password": /(?:password|passwd|pwd|secret|api_key|apikey|auth_token)\s*[=:]\s*['"][^'"]{8,}['"]/gi,
        "internal_ip": /\b(10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(1[6-9]|2[0-9]|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})\b/g,
        "internal_url": /https?:\/\/[a-zA-Z0-9\-\.]+\.(internal|corp|local|intranet|lan)\b/g
    };

    window.addEventListener('PG_SEND_FINGERPRINT', (e) => {
        fingerprint = JSON.parse(e.detail);
        console.log("PromptGuard: Interceptor armed.", fingerprint.project);
    });
    window.dispatchEvent(new CustomEvent('PG_REQUEST_FINGERPRINT'));

    function getContextPreview(text, matchStr, index) {
        const start = Math.max(0, index - 20);
        const end = Math.min(text.length, index + matchStr.length + 20);
        let preview = text.substring(start, end).replace(/\n/g, ' ');
        if (start > 0) preview = '...' + preview;
        if (end < text.length) preview = preview + '...';
        return `<div><strong style="color:#d93025">${matchStr}</strong> <br/><span style="color:#666;font-size:12px;">in: "${preview}"</span></div>`;
    }

    function scanPayload(text) {
        if (!fingerprint || !text || typeof text !== 'string') return null;
        
        let matches = [];
        let modifiedText = text;

        // 1. Check generic secrets using Regex
        for (const [key, regex] of Object.entries(SECRET_PATTERNS)) {
            let match;
            regex.lastIndex = 0; 
            while ((match = regex.exec(text)) !== null) {
                matches.push(getContextPreview(text, match[0], match.index));
                let replaceStr = `[REDACTED_SECRET_${key.toUpperCase()}]`;
                modifiedText = modifiedText.split(match[0]).join(replaceStr);
            }
        }

        // 2. Check classes
        if (fingerprint.class_names) {
            fingerprint.class_names.forEach(cls => {
                let index = text.indexOf(cls);
                if (index !== -1) {
                    matches.push(getContextPreview(text, cls, index));
                    modifiedText = modifiedText.split(cls).join(`[REDACTED_CLASS]`);
                }
            });
        }
        
        // 3. Check packages
        if (fingerprint.packages) {
            fingerprint.packages.forEach(pkg => {
                let index = text.indexOf(pkg);
                if (index !== -1) {
                    matches.push(getContextPreview(text, pkg, index));
                    modifiedText = modifiedText.split(pkg).join(`[REDACTED_PKG]`);
                }
            });
        }

        // 4. Check domain vocab (case insensitive)
        if (fingerprint.domain_vocabulary) {
            fingerprint.domain_vocabulary.forEach(word => {
                const lowerText = text.toLowerCase();
                const lowerWord = word.toLowerCase();
                let index = lowerText.indexOf(lowerWord);
                if (index !== -1) {
                    matches.push(getContextPreview(text, text.substr(index, word.length), index));
                    let rx = new RegExp(word, "ig");
                    modifiedText = modifiedText.replace(rx, `[REDACTED_DOMAIN]`);
                }
            });
        }

        return matches.length > 0 ? { matches: [...new Set(matches)], redactedText: modifiedText } : null;
    }

    // PATCH FETCH
    const unpatchedFetch = window.fetch;
    window.fetch = async function(...args) {
        if (!fingerprint) return unpatchedFetch.apply(this, args);
        let options = args[1];
        if (options && options.body && typeof options.body === 'string') {
            const scanResult = scanPayload(options.body);
            if (scanResult) {
                return new Promise((resolve, reject) => {
                    const reqId = ++requestIdCounter;
                    pendingRequests.set(reqId, {
                        type: 'fetch',
                        args: args,
                        redactedBody: scanResult.redactedText,
                        resolve,
                        reject,
                        thisArg: this
                    });
                    window.dispatchEvent(new CustomEvent('PG_BLOCK_WARNING', {
                        detail: JSON.stringify({ id: reqId, matches: scanResult.matches })
                    }));
                });
            }
        }
        return unpatchedFetch.apply(this, args);
    };

    // PATCH XHR
    const unpatchedOpen = XMLHttpRequest.prototype.open;
    const unpatchedSend = XMLHttpRequest.prototype.send;
    
    XMLHttpRequest.prototype.open = function(method, url, ...rest) {
        this._url = url;
        this._method = method;
        return unpatchedOpen.apply(this, [method, url, ...rest]);
    };

    XMLHttpRequest.prototype.send = function(body) {
        if (!fingerprint || !body || typeof body !== 'string') {
            return unpatchedSend.apply(this, [body]);
        }
        
        const scanResult = scanPayload(body);
        if (scanResult) {
            const reqId = ++requestIdCounter;
            pendingRequests.set(reqId, {
                type: 'xhr',
                xhrArg: body,
                redactedBody: scanResult.redactedText,
                thisArg: this
            });
            window.dispatchEvent(new CustomEvent('PG_BLOCK_WARNING', {
                detail: JSON.stringify({ id: reqId, matches: scanResult.matches })
            }));
            return; // Block the immediate send
        }
        
        return unpatchedSend.apply(this, [body]);
    };

    // Listen for User Decisions
    window.addEventListener('PG_ACTION_PROCEED', (e) => {
        const { id } = JSON.parse(e.detail);
        if (pendingRequests.has(id)) {
            const req = pendingRequests.get(id);
            pendingRequests.delete(id);
            if (req.type === 'fetch') {
                unpatchedFetch.apply(req.thisArg, req.args).then(req.resolve).catch(req.reject);
            } else if (req.type === 'xhr') {
                unpatchedSend.apply(req.thisArg, [req.xhrArg]);
            }
        }
    });

    window.addEventListener('PG_ACTION_REDACT', (e) => {
        const { id } = JSON.parse(e.detail);
        if (pendingRequests.has(id)) {
            const req = pendingRequests.get(id);
            pendingRequests.delete(id);
            if (req.type === 'fetch') {
                req.args[1].body = req.redactedBody;
                unpatchedFetch.apply(req.thisArg, req.args).then(req.resolve).catch(req.reject);
            } else if (req.type === 'xhr') {
                unpatchedSend.apply(req.thisArg, [req.redactedBody]);
            }
        }
    });

})();
