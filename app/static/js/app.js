// CyberHub SPA Client Router & Controller
document.addEventListener('DOMContentLoaded', async () => {
  const token = localStorage.getItem('access_token');
  if (!token) {
    window.location.href = '/login';
    return;
  }

  // Fetch Current User Profile
  let currentUser = null;
  try {
    const res = await fetch('/api/auth/me', {
      headers: { 'Authorization': `Bearer ${token}` }
    });
    const data = await res.json();
    if (res.ok && data.status === 'success') {
      currentUser = data.user;
      document.getElementById('nav-username').textContent = currentUser.username;
      const roleTag = document.getElementById('nav-role');
      roleTag.textContent = currentUser.role;
      roleTag.className = `user-role-tag role-${currentUser.role.toLowerCase()}`;

      if (currentUser.role !== 'Admin') {
        document.querySelectorAll('.admin-only').forEach(el => el.style.display = 'none');
      }
    } else {
      localStorage.clear();
      window.location.href = '/login';
      return;
    }
  } catch (err) {
    console.error("Auth check failed:", err);
  }

  // Logout handler
  document.getElementById('btn-logout').addEventListener('click', async () => {
    try {
      await fetch('/api/auth/logout', {
        method: 'POST',
        headers: { 'Authorization': `Bearer ${token}` }
      });
    } catch (e) {}
    localStorage.clear();
    window.location.href = '/login';
  });

  // Client Navigation Hash Router
  const navLinks = document.querySelectorAll('.nav-link');
  const viewContent = document.getElementById('view-content');

  const routes = {
    'dashboard': renderDashboardView,
    'soc': renderSocView,
    'incidents': renderIncidentsView,
    'threats': renderThreatsView,
    'logs': renderLogsView,
    'network': renderNetworkView,
    'vulnerability': renderVulnerabilityView,
    'tools': renderToolsView,
    'learning': renderLearningView,
    'ctf': renderCtfView,
    'labs': renderLabsView,
    'practice': renderPracticeView,
    'leaderboard': renderLeaderboardView,
    'certificates': renderCertificatesView,
    'profile': renderProfileView,
    'admin': renderAdminView
  };

  function handleNavigation() {
    const hash = window.location.hash.replace('#', '') || 'dashboard';
    navLinks.forEach(link => {
      if (link.getAttribute('href') === `#${hash}`) {
        link.classList.add('active');
        document.getElementById('page-heading').textContent = link.querySelector('.nav-text').textContent;
      } else {
        link.classList.remove('active');
      }
    });

    const renderFn = routes[hash] || renderDashboardView;
    renderFn(viewContent, token, currentUser);
  }

  window.addEventListener('hashchange', handleNavigation);
  handleNavigation();
});

// Render Functions for Views
async function renderDashboardView(container, token, user) {
  container.innerHTML = `<div style="text-align: center; padding: 2rem;"><i class="fas fa-spinner fa-spin fa-2x" style="color: var(--accent-cyan);"></i><p style="margin-top: 1rem;">Loading Platform Metrics...</p></div>`;
  try {
    const res = await fetch('/api/dashboard/stats', { headers: { 'Authorization': `Bearer ${token}` } });
    const data = await res.json();
    const g = data.global_metrics;
    const u = data.user_metrics;

    container.innerHTML = `
      <div class="grid-4">
        <div class="cyber-card">
          <div class="metric-box">
            <div><div class="metric-label">XP Points</div><div class="metric-number">${u.xp_points}</div></div>
            <i class="fas fa-bolt fa-2x" style="color: var(--accent-cyan);"></i>
          </div>
        </div>
        <div class="cyber-card">
          <div class="metric-box">
            <div><div class="metric-label">CTF Solves</div><div class="metric-number">${u.ctf_solves}</div></div>
            <i class="fas fa-flag fa-2x" style="color: var(--accent-neon);"></i>
          </div>
        </div>
        <div class="cyber-card">
          <div class="metric-box">
            <div><div class="metric-label">Certificates</div><div class="metric-number">${u.certificates_earned}</div></div>
            <i class="fas fa-certificate fa-2x" style="color: var(--accent-purple);"></i>
          </div>
        </div>
        <div class="cyber-card">
          <div class="metric-box">
            <div><div class="metric-label">Active SIEM Alerts</div><div class="metric-number">${g.active_alerts}</div></div>
            <i class="fas fa-exclamation-triangle fa-2x" style="color: var(--accent-danger);"></i>
          </div>
        </div>
      </div>

      <div class="grid-2">
        <div class="cyber-card">
          <h3 class="card-title"><i class="fas fa-bell"></i> Live Security Alerts</h3>
          <table class="cyber-table">
            <thead><tr><th>Severity</th><th>Alert Title</th><th>Target Asset</th></tr></thead>
            <tbody>
              ${data.recent_alerts.map(a => `
                <tr>
                  <td><span class="badge-status bg-${a.severity.toLowerCase()}">${a.severity}</span></td>
                  <td>${a.title}</td>
                  <td>${a.affected_asset}</td>
                </tr>
              `).join('')}
            </tbody>
          </table>
        </div>

        <div class="cyber-card">
          <h3 class="card-title"><i class="fas fa-server"></i> SIEM Log Stream</h3>
          <table class="cyber-table">
            <thead><tr><th>Time</th><th>Source IP</th><th>Log Source</th><th>Level</th></tr></thead>
            <tbody>
              ${data.recent_logs.map(l => `
                <tr>
                  <td>${l.timestamp ? l.timestamp.split('T')[1].substring(0,8) : 'NOW'}</td>
                  <td>${l.source_ip}</td>
                  <td>${l.log_source}</td>
                  <td><span class="badge-status bg-normal">${l.log_level}</span></td>
                </tr>
              `).join('')}
            </tbody>
          </table>
        </div>
      </div>
    `;
  } catch (err) {
    container.innerHTML = `<div class="cyber-card"><p style="color: var(--accent-danger);">Failed to load dashboard stats.</p></div>`;
  }
}

async function renderSocView(container, token, user) {
  container.innerHTML = `<div style="text-align: center; padding: 2rem;"><i class="fas fa-spinner fa-spin fa-2x" style="color: var(--accent-cyan);"></i></div>`;
  const res = await fetch('/api/soc/alerts', { headers: { 'Authorization': `Bearer ${token}` } });
  const data = await res.json();

  container.innerHTML = `
    <div class="cyber-card">
      <h3 class="card-title"><i class="fas fa-user-shield"></i> SOC Security Alerts Triage</h3>
      <table class="cyber-table">
        <thead><tr><th>ID</th><th>Title</th><th>Category</th><th>Severity</th><th>Status</th><th>Asset</th></tr></thead>
        <tbody>
          ${data.alerts.map(a => `
            <tr>
              <td>#${a.id}</td>
              <td>${a.title}</td>
              <td>${a.category}</td>
              <td><span class="badge-status bg-${a.severity.toLowerCase()}">${a.severity}</span></td>
              <td>${a.status}</td>
              <td>${a.affected_asset}</td>
            </tr>
          `).join('')}
        </tbody>
      </table>
    </div>
  `;
}

async function renderIncidentsView(container, token, user) {
  const res = await fetch('/api/soc/incidents', { headers: { 'Authorization': `Bearer ${token}` } });
  const data = await res.json();

  container.innerHTML = `
    <div class="cyber-card">
      <h3 class="card-title"><i class="fas fa-ticket-alt"></i> Incident Response Tickets</h3>
      <table class="cyber-table">
        <thead><tr><th>Ticket #</th><th>Title</th><th>Priority</th><th>Status</th><th>Assigned To</th></tr></thead>
        <tbody>
          ${data.incidents.map(i => `
            <tr>
              <td><strong>${i.ticket_number}</strong></td>
              <td>${i.title}</td>
              <td><span class="badge-status bg-${i.priority.toLowerCase()}">${i.priority}</span></td>
              <td>${i.status}</td>
              <td>${i.assigned_to}</td>
            </tr>
          `).join('')}
        </tbody>
      </table>
    </div>
  `;
}

async function renderThreatsView(container, token, user) {
  const res = await fetch('/api/soc/threat-intel', { headers: { 'Authorization': `Bearer ${token}` } });
  const data = await res.json();

  container.innerHTML = `
    <div class="cyber-card">
      <h3 class="card-title"><i class="fas fa-bug"></i> Threat Intelligence &amp; IOC Lookup</h3>
      <table class="cyber-table">
        <thead><tr><th>Indicator Value</th><th>Type</th><th>Threat Actor</th><th>Confidence</th><th>CVE Ref</th></tr></thead>
        <tbody>
          ${data.iocs.map(i => `
            <tr>
              <td><code style="color: var(--accent-cyan);">${i.indicator_value}</code></td>
              <td>${i.indicator_type}</td>
              <td>${i.threat_actor}</td>
              <td>${i.confidence_score}%</td>
              <td>${i.cve_reference || 'N/A'}</td>
            </tr>
          `).join('')}
        </tbody>
      </table>
    </div>
  `;
}

async function renderLogsView(container, token, user) {
  container.innerHTML = `
    <div class="cyber-card">
      <h3 class="card-title"><i class="fas fa-file-alt"></i> Log Analyzer &amp; Anomaly Parser</h3>
      <div class="form-group">
        <label class="form-label">Raw Log Stream Input</label>
        <textarea id="log-input" class="cyber-input" rows="5" style="font-family: monospace;">192.168.1.10 - - [29/Aug/2026:10:15:32 +0000] "GET /login?user=admin' OR '1'='1 HTTP/1.1" 200 4520
192.168.1.12 - - [29/Aug/2026:10:16:01 +0000] "GET /etc/passwd HTTP/1.1" 404 180</textarea>
      </div>
      <button class="btn-cyber" id="btn-parse-logs"><i class="fas fa-play"></i> Parse &amp; Analyze Logs</button>
    </div>
    <div id="log-output-card" class="cyber-card" style="display: none;">
      <h3 class="card-title"><i class="fas fa-list-check"></i> Parsed Results</h3>
      <div id="log-parsed-container"></div>
    </div>
  `;

  document.getElementById('btn-parse-logs').addEventListener('click', async () => {
    const logs = document.getElementById('log-input').value;
    const res = await fetch('/api/log-analyzer/parse', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Authorization': `Bearer ${token}` },
      body: JSON.stringify({ logs, type: 'web' })
    });
    const data = await res.json();
    document.getElementById('log-output-card').style.display = 'block';
    document.getElementById('log-parsed-container').innerHTML = `
      <p style="margin-bottom: 1rem; color: var(--accent-neon);">Total Lines: ${data.total_lines} | Anomalies Found: ${data.anomalies_found}</p>
      <table class="cyber-table">
        <thead><tr><th>IP</th><th>Method</th><th>Path</th><th>Status</th><th>Detected Anomaly</th></tr></thead>
        <tbody>
          ${data.parsed_logs.map(p => `
            <tr>
              <td>${p.ip || 'N/A'}</td>
              <td>${p.method || 'N/A'}</td>
              <td><code>${p.path || p.raw}</code></td>
              <td>${p.status || '-'}</td>
              <td><span class="badge-status ${p.anomaly !== 'Normal' ? 'bg-critical' : 'bg-normal'}">${p.anomaly}</span></td>
            </tr>
          `).join('')}
        </tbody>
      </table>
    `;
  });
}

async function renderNetworkView(container, token, user) {
  const res = await fetch('/api/network/packets', { headers: { 'Authorization': `Bearer ${token}` } });
  const data = await res.json();

  container.innerHTML = `
    <div class="cyber-card">
      <h3 class="card-title"><i class="fas fa-network-wired"></i> Captured Packet Frames Viewer</h3>
      <table class="cyber-table">
        <thead><tr><th>Time</th><th>Source IP</th><th>Destination IP</th><th>Protocol</th><th>Length</th><th>Header Info</th></tr></thead>
        <tbody>
          ${data.packets.map(p => `
            <tr>
              <td>${p.time}</td>
              <td>${p.source}</td>
              <td>${p.destination}</td>
              <td><span class="badge-status bg-normal">${p.protocol}</span></td>
              <td>${p.length} B</td>
              <td><code style="font-size: 0.8rem;">${p.info}</code></td>
            </tr>
          `).join('')}
        </tbody>
      </table>
    </div>
  `;
}

async function renderVulnerabilityView(container, token, user) {
  container.innerHTML = `
    <div class="cyber-card">
      <h3 class="card-title"><i class="fas fa-search-code"></i> SAST Code Auditor</h3>
      <div class="form-group">
        <label class="form-label">Source Code Snippet</label>
        <textarea id="sast-code-input" class="cyber-input" rows="6" style="font-family: monospace;">query = f"SELECT * FROM users WHERE name = '{user_input}'"
password = "supersecretpassword123"
eval(user_data)</textarea>
      </div>
      <button class="btn-cyber" id="btn-run-sast"><i class="fas fa-bug"></i> Run SAST Security Audit</button>
    </div>
    <div id="sast-result-card" class="cyber-card" style="display: none;">
      <h3 class="card-title"><i class="fas fa-shield-cat"></i> Audit Findings</h3>
      <div id="sast-output-content"></div>
    </div>
  `;

  document.getElementById('btn-run-sast').addEventListener('click', async () => {
    const code = document.getElementById('sast-code-input').value;
    const res = await fetch('/api/vulnerability/sast-scan', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Authorization': `Bearer ${token}` },
      body: JSON.stringify({ code, language: 'python' })
    });
    const data = await res.json();
    const r = data.result;

    document.getElementById('sast-result-card').style.display = 'block';
    document.getElementById('sast-output-content').innerHTML = `
      <p style="margin-bottom: 1rem;">Security Score: <strong style="color: var(--accent-cyan); font-size: 1.2rem;">${r.security_score} / 100</strong></p>
      <table class="cyber-table">
        <thead><tr><th>Line #</th><th>Rule Name</th><th>Severity</th><th>Code Snippet</th><th>Recommendation</th></tr></thead>
        <tbody>
          ${r.findings.map(f => `
            <tr>
              <td>Line ${f.line_number}</td>
              <td>${f.rule_name}</td>
              <td><span class="badge-status bg-${f.severity.toLowerCase()}">${f.severity}</span></td>
              <td><code>${f.code_snippet}</code></td>
              <td>${f.recommendation}</td>
            </tr>
          `).join('')}
        </tbody>
      </table>
    `;
  });
}

async function renderToolsView(container, token, user) {
  container.innerHTML = `
    <div class="grid-2">
      <div class="cyber-card">
        <h3 class="card-title"><i class="fas fa-hashtag"></i> Cryptographic Hash Generator</h3>
        <div class="form-group">
          <label class="form-label">Input Text</label>
          <input type="text" id="hash-text" class="cyber-input" value="CyberHub2026">
        </div>
        <div class="form-group">
          <label class="form-label">Algorithm</label>
          <select id="hash-algo" class="cyber-input">
            <option value="sha256">SHA-256</option>
            <option value="md5">MD5</option>
            <option value="sha1">SHA-1</option>
            <option value="sha512">SHA-512</option>
          </select>
        </div>
        <button class="btn-cyber" id="btn-calc-hash">Calculate Hash</button>
        <div style="margin-top: 1rem;">
          <label class="form-label">Output Hash</label>
          <input type="text" id="hash-output" class="cyber-input" readonly style="color: var(--accent-cyan); font-family: monospace;">
        </div>
      </div>

      <div class="cyber-card">
        <h3 class="card-title"><i class="fas fa-network-wired"></i> IPv4 Subnet Calculator</h3>
        <div class="form-group">
          <label class="form-label">IP Address</label>
          <input type="text" id="subnet-ip" class="cyber-input" value="192.168.1.1">
        </div>
        <div class="form-group">
          <label class="form-label">CIDR Mask (/x)</label>
          <input type="number" id="subnet-mask" class="cyber-input" value="24" min="0" max="32">
        </div>
        <button class="btn-cyber" id="btn-calc-subnet">Calculate Subnet</button>
        <div id="subnet-output" style="margin-top: 1rem;"></div>
      </div>
    </div>
  `;

  document.getElementById('btn-calc-hash').addEventListener('click', async () => {
    const text = document.getElementById('hash-text').value;
    const algorithm = document.getElementById('hash-algo').value;
    const res = await fetch('/api/tools/hash', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Authorization': `Bearer ${token}` },
      body: JSON.stringify({ text, algorithm })
    });
    const data = await res.json();
    document.getElementById('hash-output').value = data.hash;
  });

  document.getElementById('btn-calc-subnet').addEventListener('click', async () => {
    const ip = document.getElementById('subnet-ip').value;
    const mask = document.getElementById('subnet-mask').value;
    const res = await fetch('/api/tools/subnet', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Authorization': `Bearer ${token}` },
      body: JSON.stringify({ ip, mask })
    });
    const data = await res.json();
    const r = data.result;
    document.getElementById('subnet-output').innerHTML = `
      <p style="color: var(--accent-cyan); font-size: 0.9rem;">Network: ${r.network_address} | Broadcast: ${r.broadcast_address}</p>
      <p style="color: var(--text-muted); font-size: 0.9rem;">Usable Hosts: ${r.usable_hosts} (${r.first_usable} - ${r.last_usable})</p>
    `;
  });
}

async function renderLearningView(container, token, user) {
  const res = await fetch('/api/learning/courses', { headers: { 'Authorization': `Bearer ${token}` } });
  const data = await res.json();

  container.innerHTML = `
    <div class="grid-3">
      ${data.courses.map(c => `
        <div class="cyber-card">
          <h3 class="card-title"><i class="${c.icon_class}"></i> ${c.title}</h3>
          <p style="color: var(--text-muted); font-size: 0.9rem; margin-bottom: 1rem;">${c.description}</p>
          <div style="display: flex; justify-content: space-between; align-items: center;">
            <span class="badge-status bg-normal">${c.difficulty}</span>
            <span style="font-size: 0.85rem; color: var(--text-muted);">${c.estimated_hours} Hours</span>
          </div>
        </div>
      `).join('')}
    </div>
  `;
}

async function renderCtfView(container, token, user) {
  const res = await fetch('/api/ctf/challenges', { headers: { 'Authorization': `Bearer ${token}` } });
  const data = await res.json();

  container.innerHTML = `
    <div class="grid-3">
      ${data.challenges.map(ch => `
        <div class="cyber-card">
          <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 0.5rem;">
            <span class="badge-status bg-${ch.difficulty.toLowerCase()}">${ch.difficulty}</span>
            <strong style="color: var(--accent-cyan);">${ch.points} PTS</strong>
          </div>
          <h3 class="card-title">${ch.title}</h3>
          <p style="color: var(--text-muted); font-size: 0.85rem; margin-bottom: 1rem;">${ch.description}</p>
          <div class="form-group">
            <input type="text" id="flag-input-${ch.id}" class="cyber-input" placeholder="CYBERHUB{...}">
          </div>
          <button class="btn-cyber" onclick="submitCtfFlag(${ch.id})">Submit Flag</button>
        </div>
      `).join('')}
    </div>
  `;
}

window.submitCtfFlag = async function(chId) {
  const token = localStorage.getItem('access_token');
  const flag = document.getElementById(`flag-input-${chId}`).value;
  const res = await fetch(`/api/ctf/challenges/${chId}/submit`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'Authorization': `Bearer ${token}` },
    body: JSON.stringify({ flag })
  });
  const data = await res.json();
  alert(data.message);
};

async function renderLabsView(container, token, user) {
  const res = await fetch('/api/labs/environments', { headers: { 'Authorization': `Bearer ${token}` } });
  const data = await res.json();

  container.innerHTML = `
    <div class="grid-2">
      ${data.labs.map(l => `
        <div class="cyber-card">
          <h3 class="card-title"><i class="fas fa-flask"></i> ${l.title}</h3>
          <p style="color: var(--text-muted); font-size: 0.9rem; margin-bottom: 1rem;">${l.description}</p>
          <button class="btn-cyber"><i class="fas fa-terminal"></i> Launch Interactive Sandbox</button>
        </div>
      `).join('')}
    </div>
  `;
}

async function renderPracticeView(container, token, user) {
  const res = await fetch('/api/practice/exercises', { headers: { 'Authorization': `Bearer ${token}` } });
  const data = await res.json();

  container.innerHTML = `
    <div class="cyber-card">
      <h3 class="card-title"><i class="fas fa-code"></i> Secure Coding Sandbox</h3>
      <p style="color: var(--text-muted); font-size: 0.9rem; margin-bottom: 1rem;">Review vulnerable code and submit safe code patches.</p>
      <div class="form-group">
        <textarea id="practice-code-input" class="cyber-input" rows="8" style="font-family: monospace;">${data.exercises[0].vulnerable_code}</textarea>
      </div>
      <button class="btn-cyber" id="btn-submit-patch"><i class="fas fa-check"></i> Evaluate Patch</button>
    </div>
  `;
}

async function renderLeaderboardView(container, token, user) {
  const res = await fetch('/api/ctf/leaderboard', { headers: { 'Authorization': `Bearer ${token}` } });
  const data = await res.json();

  container.innerHTML = `
    <div class="cyber-card">
      <h3 class="card-title"><i class="fas fa-trophy"></i> Global CyberHub Leaderboard</h3>
      <table class="cyber-table">
        <thead><tr><th>Rank</th><th>User</th><th>Full Name</th><th>Role</th><th>XP Points</th></tr></thead>
        <tbody>
          ${data.leaderboard.map(l => `
            <tr>
              <td><strong>#${l.rank}</strong></td>
              <td>${l.username}</td>
              <td>${l.full_name}</td>
              <td><span class="badge-status bg-normal">${l.role}</span></td>
              <td><strong style="color: var(--accent-cyan);">${l.xp_points} XP</strong></td>
            </tr>
          `).join('')}
        </tbody>
      </table>
    </div>
  `;
}

async function renderCertificatesView(container, token, user) {
  container.innerHTML = `
    <div class="cyber-card">
      <h3 class="card-title"><i class="fas fa-certificate"></i> My Issued Certificates</h3>
      <p style="color: var(--text-muted); font-size: 0.9rem;">Complete courses to earn verifiable cryptographic certificates.</p>
    </div>
  `;
}

async function renderProfileView(container, token, user) {
  container.innerHTML = `
    <div class="cyber-card">
      <h3 class="card-title"><i class="fas fa-user-cog"></i> User Profile &amp; Preferences</h3>
      <p style="color: var(--text-muted); font-size: 0.9rem;">Username: ${user.username}</p>
      <p style="color: var(--text-muted); font-size: 0.9rem;">Email: ${user.email}</p>
      <p style="color: var(--text-muted); font-size: 0.9rem;">Role: ${user.role}</p>
    </div>
  `;
}

async function renderAdminView(container, token, user) {
  const res = await fetch('/api/admin/users', { headers: { 'Authorization': `Bearer ${token}` } });
  const data = await res.json();

  container.innerHTML = `
    <div class="cyber-card">
      <h3 class="card-title"><i class="fas fa-user-lock"></i> Platform User Administration</h3>
      <table class="cyber-table">
        <thead><tr><th>ID</th><th>Username</th><th>Email</th><th>Role</th><th>Status</th></tr></thead>
        <tbody>
          ${data.users.map(u => `
            <tr>
              <td>#${u.id}</td>
              <td>${u.username}</td>
              <td>${u.email}</td>
              <td><span class="badge-status bg-normal">${u.role}</span></td>
              <td>${u.is_active ? 'Active' : 'Inactive'}</td>
            </tr>
          `).join('')}
        </tbody>
      </table>
    </div>
  `;
}
