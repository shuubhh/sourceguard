document.getElementById('fingerprint-file').addEventListener('change', handleFileSelect, false);

function handleFileSelect(event) {
    const file = event.target.files[0];
    if (!file) return;

    const reader = new FileReader();
    reader.onload = function(e) {
        try {
            const json = JSON.parse(e.target.result);
            if (!json.project || !json.version) {
                throw new Error("Invalid fingerprint format.");
            }
            
            chrome.storage.local.set({ fingerprint: json }, () => {
                const status = document.getElementById('status');
                status.className = '';
                status.textContent = `Successfully loaded fingerprint for project: ${json.project} v${json.version}`;
                status.style.color = 'green';
            });
        } catch (error) {
            const status = document.getElementById('status');
            status.className = 'error';
            status.textContent = 'Error parsing JSON: ' + error.message;
            status.style.color = 'red';
        }
    };
    reader.readAsText(file);
}
