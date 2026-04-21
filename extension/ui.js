let currentBlockId = null;

window.addEventListener('PG_BLOCK_WARNING', (e) => {
    const data = JSON.parse(e.detail);
    currentBlockId = data.id;
    
    const overlay = document.getElementById('promptguard-overlay');
    const matchesDiv = document.getElementById('promptguard-matches');
    
    matchesDiv.innerHTML = data.matches.join('<hr style="border: 0; border-top: 1px solid #ccc; margin: 8px 0;" />');
    overlay.style.display = 'flex';
});

document.addEventListener('click', (e) => {
    if (e.target.id === 'pg-proceed' && currentBlockId) {
        document.getElementById('promptguard-overlay').style.display = 'none';
        window.dispatchEvent(new CustomEvent('PG_ACTION_PROCEED', {
            detail: JSON.stringify({ id: currentBlockId })
        }));
        currentBlockId = null;
    }
    
    if (e.target.id === 'pg-redact' && currentBlockId) {
        document.getElementById('promptguard-overlay').style.display = 'none';
        window.dispatchEvent(new CustomEvent('PG_ACTION_REDACT', {
            detail: JSON.stringify({ id: currentBlockId })
        }));
        currentBlockId = null;
    }
});
