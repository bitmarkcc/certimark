function showHash(hex) {
  return hex || '';
}

function showTrustSignerPrompt(pubkey, tabId) {
  var content = document.getElementById('content');
  content.innerHTML = '<div class="domain">Trust this signing key?</div>'
    + '<div class="cert-info"><span class="label">Public key:</span><div class="value" style="margin-top:4px;">' + pubkey + '</div></div>'
    + '<p style="color:#A6ADC8;font-size:12px;margin:10px 0;">If you trust this key, certificates signed by it will show a green shield.</p>'
    + '<button class="btn" id="trust-yes" style="margin-right:8px;border-color:#2E7D32;color:#A6E3A1;">Yes, trust</button>'
    + '<button class="btn" id="trust-no">No</button>';

  document.getElementById('trust-yes').addEventListener('click', function() {
    browser.runtime.sendMessage({ type: 'trustSigner', pubkey: pubkey, tabId: tabId }).then(function() {
      content.innerHTML = '<div class="status green"><span class="status-icon">&#10004;</span><span class="status-text">Key trusted. Certificates signed by this key will show a green shield.</span></div>';
    });
  });

  document.getElementById('trust-no').addEventListener('click', function() {
    window.close();
  });
}

function renderSignerInfo(certDetails, signerPubkeys, tabId) {
  if (!signerPubkeys || signerPubkeys.length === 0) return;

  var signerDiv = document.createElement('div');
  signerDiv.className = 'cert-info';

  var html = '<span class="label">Signed by: </span>';
  html += '<a href="#" class="signer-link" data-pubkey="' + signerPubkeys[0] + '">' + signerPubkeys[0] + '</a>';
  if (signerPubkeys.length > 1) {
    html += ' <a href="#" id="expand-signers">and ' + (signerPubkeys.length - 1) + ' more</a>';
  }
  html += '<div id="all-signers" style="display:none">';
  var max = Math.min(signerPubkeys.length, 1024);
  for (var i = 1; i < max; i++) {
    html += '<div style="margin-top:3px;"><a href="#" class="signer-link" data-pubkey="' + signerPubkeys[i] + '">' + signerPubkeys[i] + '</a></div>';
  }
  html += '</div>';

  signerDiv.innerHTML = html;
  certDetails.appendChild(signerDiv);

  // Expand handler
  var expandBtn = document.getElementById('expand-signers');
  if (expandBtn) {
    expandBtn.addEventListener('click', function(e) {
      e.preventDefault();
      document.getElementById('all-signers').style.display = 'block';
      this.style.display = 'none';
    });
  }

  // Signer link handlers
  var signerLinks = signerDiv.querySelectorAll('.signer-link');
  for (var i = 0; i < signerLinks.length; i++) {
    signerLinks[i].addEventListener('click', function(e) {
      e.preventDefault();
      showTrustSignerPrompt(this.getAttribute('data-pubkey'), tabId);
    });
  }
}

async function init() {
  const tabs = await browser.tabs.query({ active: true, currentWindow: true });
  if (!tabs || tabs.length === 0) return;

  const tab = tabs[0];
  const state = await browser.runtime.sendMessage({ type: 'getState', tabId: tab.id });

  document.getElementById('loading').style.display = 'none';
  document.getElementById('content').style.display = 'block';

  const domainEl = document.getElementById('domain');
  const statusBox = document.getElementById('status-box');
  const certDetails = document.getElementById('cert-details');
  const actions = document.getElementById('actions');

  if (!state) {
    domainEl.textContent = new URL(tab.url).hostname;
    statusBox.innerHTML = '<div class="status grey"><span class="status-icon">-</span><span class="status-text">No data for this page</span></div>';
    return;
  }

  domainEl.textContent = state.domain;
  if (state.apiData && state.apiData.description) {
    var descEl = document.createElement('div');
    descEl.className = 'description';
    descEl.textContent = state.apiData.description;
    domainEl.after(descEl);
  }

  if (state.status === 'signed_trusted') {
    statusBox.innerHTML = '<div class="status green"><span class="status-icon">&#10004;</span><span class="status-text">Certificate signed by a trusted key</span></div>';

    var cert = state.apiData.certs[state.matchIndex];
    var html = '<div class="cert-info">';
    html += '<div><span class="label">Browser cert: </span><span class="value">' + showHash(state.browserCertHash) + '</span></div>';
    html += '<div><span class="label">Trusted signer: </span><span class="value">' + state.trustedSignerKey + '</span></div>';
    if (cert) {
      html += '<div><span class="label">Weight: </span><span class="cert-weight">' + cert.weight.toLocaleString() + '</span></div>';
    }
    html += '</div>';
    certDetails.innerHTML = html;

  } else if (state.status === 'match_top' || state.status === 'trusted') {
    var label = state.status === 'trusted' ? 'Certificate trusted by you' :
                state.keyMatch ? 'Verified (same public key)' : 'Certificate verified';
    statusBox.innerHTML = '<div class="status green"><span class="status-icon">&#10004;</span><span class="status-text">' + label + '</span></div>';

    var cert = state.status === 'trusted' ? null : state.apiData.certs[state.matchIndex];
    var html = '<div class="cert-info">';
    html += '<div><span class="label">Browser cert: </span><span class="value">' + showHash(state.browserCertHash) + '</span></div>';
    if (cert) {
      if (state.keyMatch) {
        html += '<div><span class="label">Marked cert: </span><span class="value">' + showHash(cert.hash_hex) + '</span></div>';
      }
      html += '<div><span class="label">Weight: </span><span class="cert-weight">' + cert.weight.toLocaleString() + '</span></div>';
    }
    html += '</div>';
    certDetails.innerHTML = html;

    // Show signer info for match_top too
    if (cert && cert.signerPubkeys && cert.signerPubkeys.length > 0) {
      renderSignerInfo(certDetails, cert.signerPubkeys, tab.id);
    }

  } else if (state.status === 'match_other') {
    var matchedCert = state.apiData.certs[state.matchIndex];
    var topCert = state.apiData.certs[0];

    var yellowLabel = state.keyMatch ? 'Public key matches a marked cert, but a higher-weighted cert exists' :
                                       'Certificate matches a marked cert, but a higher-weighted cert exists';
    statusBox.innerHTML = '<div class="status yellow"><span class="status-icon">&#9888;</span><span class="status-text">' + yellowLabel + '</span></div>';

    var html = '<div class="cert-info">';
    html += '<div><span class="label">Browser cert: </span><span class="value">' + showHash(state.browserCertHash) + '</span></div>';
    html += '<div><span class="label">This cert weight: </span><span class="cert-weight">' + matchedCert.weight.toLocaleString() + '</span></div>';
    html += '<div><span class="label">Top cert weight: </span><span class="cert-weight">' + topCert.weight.toLocaleString() + '</span></div>';
    html += '<div><span class="label">Top cert hash: </span><span class="value">' + showHash(topCert.hash_hex) + '</span></div>';
    html += '</div>';
    certDetails.innerHTML = html;

    // Show signer info if the matched cert is signed
    if (matchedCert.signerPubkeys && matchedCert.signerPubkeys.length > 0) {
      renderSignerInfo(certDetails, matchedCert.signerPubkeys, tab.id);
    }

    actions.innerHTML = '<button class="btn btn-trust" id="trust-btn">Trust this certificate</button>';
    document.getElementById('trust-btn').addEventListener('click', function() {
      browser.runtime.sendMessage({
        type: 'trustCert',
        tabId: tab.id,
        domain: state.domain,
        certHash: state.browserCertHash
      }).then(function() {
        statusBox.innerHTML = '<div class="status green"><span class="status-icon">&#10004;</span><span class="status-text">Certificate trusted by you</span></div>';
        actions.innerHTML = '';
      });
    });

  } else if (state.status === 'no_match') {
    statusBox.innerHTML = '<div class="status red"><span class="status-icon">&#10008;</span><span class="status-text">Certificate does NOT match any marked certificate</span></div>';

    var html = '<div class="cert-info">';
    html += '<div><span class="label">Browser cert: </span><span class="value">' + showHash(state.browserCertHash) + '</span></div>';
    html += '</div>';
    if (state.apiData && state.apiData.certs && state.apiData.certs.length > 0) {
      html += '<div class="cert-info"><div><span class="label">Marked certs:</span></div>';
      for (var i = 0; i < state.apiData.certs.length; i++) {
        var c = state.apiData.certs[i];
        html += '<div><span class="value">' + showHash(c.hash_hex) + '</span> <span class="cert-weight">w:' + c.weight.toLocaleString() + '</span></div>';
      }
      html += '</div>';
    }
    certDetails.innerHTML = html;

  } else if (state.status === 'not_marked') {
    statusBox.innerHTML = '<div class="status grey"><span class="status-icon">-</span><span class="status-text">This domain has no marked certificates via Linkmark</span></div>';

    certDetails.innerHTML = '<div class="cert-info"><div><span class="label">Browser cert: </span><span class="value">' + showHash(state.browserCertHash) + '</span></div></div>';

  } else if (state.status === 'error') {
    statusBox.innerHTML = '<div class="status grey"><span class="status-icon">E</span><span class="status-text">Could not reach Certimark API</span></div>';
  }
}

init();
