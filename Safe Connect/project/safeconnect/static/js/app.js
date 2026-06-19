// Application State
let state = {
    token: localStorage.getItem('safeconnect_token') || null,
    user: null,
    currentAppTab: 'feed', // feed, chat, profile
    authTab: 'login', // login, register
    selectedConversation: null, // { id, user }
    simulatedImageUrl: null,
    pollingIntervals: []
};

// Chart.js Instances
let riskChartInstance = null;
let threatChartInstance = null;

// Initialize App
document.addEventListener('DOMContentLoaded', () => {
    lucide.createIcons();
    initCharts();
    
    if (state.token) {
        bootstrapUserSession();
    } else {
        showLoggedOutView();
    }
    
    // Start public stats polling (everyone can see the SOC)
    startPublicPolling();
});

// Start background dashboard polling
function startPublicPolling() {
    refreshDashboard();
    const interval = setInterval(refreshDashboard, 3000);
    state.pollingIntervals.push(interval);
}

// Start authenticated polling (chat history, stories, follow requests)
function startAuthPolling() {
    const chatInterval = setInterval(() => {
        if (state.currentAppTab === 'chat') {
            fetchConversations();
            if (state.selectedConversation) {
                fetchChatHistory(state.selectedConversation.id);
            }
        } else if (state.currentAppTab === 'profile') {
            fetchPendingRequests();
        }
    }, 2000);
    state.pollingIntervals.push(chatInterval);
}

// Clear all background timers
function clearPolling() {
    state.pollingIntervals.forEach(clearInterval);
    state.pollingIntervals = [];
}

// Fetch stats and update Chart.js
async function refreshDashboard() {
    try {
        const threatFilter = document.getElementById('log-threat-filter').value;
        const res = await apiRequest(`/api/admin/dashboard/stats`, 'GET');
        
        // Update metric values
        document.getElementById('soc-total-requests').innerText = res.stats.total_requests;
        document.getElementById('soc-threat-count').innerText = res.stats.total_threats;
        document.getElementById('soc-spam-alerts').innerText = res.threat_types?.SPAM || 0;
        const spamSummaryCount = document.getElementById('spam-alert-summary-count');
        if (spamSummaryCount) {
            spamSummaryCount.innerText = `${res.threat_types?.SPAM || 0}`;
        }
        document.getElementById('soc-blocked-ips').innerText = res.stats.blocked_ips;
        const activeBlocked = res.active_blocked_ips || [];
        document.getElementById('active-blocked-count').innerText = `${activeBlocked.length} active`;
        const blockedList = document.getElementById('blocked-ip-list');
        if (activeBlocked.length > 0) {
            blockedList.innerText = activeBlocked.map(item => `${item.ip_address} — expires in ${item.expires_in_seconds}s`).join('\n');
        } else {
            blockedList.innerText = 'No active blocked IPs at the moment.';
        }

        const spamLogs = res.recent_spam_logs || [];
        document.getElementById('spam-incident-count').innerText = `${spamLogs.length} latest`;
        const spamSummary = document.getElementById('spam-incident-summary');
        const spamDetails = document.getElementById('spam-alert-details');
        if (spamLogs.length > 0) {
            spamDetails.innerText = `Most recent spam detection: ${spamLogs[0].action || spamLogs[0].endpoint || 'unknown event'} from ${spamLogs[0].ip_address || 'unknown IP'} at ${new Date(spamLogs[0].timestamp).toLocaleTimeString()}.`;
            spamSummary.innerHTML = spamLogs.map(log => `
                <div class="p-3 rounded-lg bg-slate-900 border border-slate-800">
                    <div class="flex items-center justify-between gap-2">
                        <span class="text-[10px] text-slate-400">${log.threat_type || 'SPAM'}</span>
                        <span class="text-[10px] text-rose-300">${log.threat_level}</span>
                    </div>
                    <p class="text-[11px] text-slate-300 mt-2 truncate" title="${log.action || log.endpoint}">${log.action || log.endpoint}</p>
                    <div class="mt-2 text-[10px] text-slate-500 flex items-center justify-between">
                        <span>${log.ip_address || 'unknown IP'}</span>
                        <span>${new Date(log.timestamp).toLocaleTimeString()}</span>
                    </div>
                </div>
            `).join('');
        } else {
            spamDetails.innerText = 'No spam events detected yet.';
            spamSummary.innerHTML = '<p class="text-slate-500">No spam incident details available.</p>';
        }

        const recentIncidents = res.recent_incidents || [];
        document.getElementById('recent-incident-count').innerText = `${recentIncidents.length} latest`;
        const incidentContainer = document.getElementById('recent-incident-list');
        if (recentIncidents.length > 0) {
            incidentContainer.innerHTML = recentIncidents.map(incident => `
                <div class="p-3 rounded-lg bg-slate-900 border border-slate-800">
                    <div class="flex items-center justify-between gap-2">
                        <span class="text-[10px] text-slate-400">${incident.type}</span>
                        <span class="text-[10px] text-rose-300">${incident.severity}</span>
                    </div>
                    <p class="text-[11px] text-slate-300 mt-2 truncate" title="${incident.payload || 'No payload'}">${incident.payload ? incident.payload : 'No payload details available'}</p>
                    <div class="mt-2 text-[10px] text-slate-500 flex items-center justify-between">
                        <span>${incident.username || 'anon'}</span>
                        <span>${new Date(incident.timestamp).toLocaleTimeString()}</span>
                    </div>
                </div>
            `).join('');
        } else {
            incidentContainer.innerHTML = '<p class="text-slate-500">No incidents recorded in the last cycle.</p>';
        }
        
        // Update live user risk score card
        if (state.user) {
            // Re-fetch my user object from database to get fresh risk score from audits
            const userProfile = await apiRequest(`/api/social/profile/me`, 'GET');
            const userRisk = await apiRequest(`/api/admin/audit-logs?limit=50`, 'GET');
            
            // Calculate dynamic client risk of the logged-in user session
            let score = 0;
            const myAudits = userRisk.filter(l => l.username === state.user.username);
            myAudits.forEach(log => {
                if (log.threat_level === 'LOW') score += 10;
                else if (log.threat_level === 'MEDIUM') score += 25;
                else if (log.threat_level === 'HIGH') score += 50;
            });
            score = Math.min(score, 100);
            
            document.getElementById('soc-risk-score').innerText = `${score} / 100`;
            const bgContainer = document.getElementById('soc-risk-color-bg');
            
            // Modify risk meter color indicators
            if (score <= 30) {
                bgContainer.className = "w-10 h-10 rounded-lg bg-emerald-950/60 border border-emerald-900/30 flex items-center justify-center flex-shrink-0 text-emerald-400";
            } else if (score <= 70) {
                bgContainer.className = "w-10 h-10 rounded-lg bg-amber-950/60 border border-amber-900/30 flex items-center justify-center flex-shrink-0 text-amber-400";
            } else {
                bgContainer.className = "w-10 h-10 rounded-lg bg-rose-950/60 border border-rose-900/30 flex items-center justify-center flex-shrink-0 text-rose-400";
            }
        } else {
            document.getElementById('soc-risk-score').innerText = '0 / 100';
        }

        // Update Charts
        updateCharts(res.risk_distribution, res.threat_types);

        // Update Audit Table
        // Filter table in JS or API based on log-threat-filter
        let logsToRender = res.recent_logs;
        if (threatFilter !== 'ALL') {
            logsToRender = logsToRender.filter(log => log.threat_level === threatFilter);
        }
        renderAuditLogs(logsToRender);

    } catch (err) {
        console.error("Failed to sync SOC metrics:", err);
    }
}

// Chart.js initialization
function initCharts() {
    const riskCtx = document.getElementById('riskChart').getContext('2d');
    const threatCtx = document.getElementById('threatTypeChart').getContext('2d');
    
    riskChartInstance = new Chart(riskCtx, {
        type: 'doughnut',
        data: {
            labels: ['NONE', 'LOW', 'MEDIUM', 'HIGH'],
            datasets: [{
                data: [0, 0, 0, 0],
                backgroundColor: ['#10b981', '#3b82f6', '#f59e0b', '#ef4444'],
                borderWidth: 1,
                borderColor: '#1e293b'
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: { position: 'bottom', labels: { boxWidth: 10, color: '#94a3b8', font: { size: 10 } } },
                title: { display: true, text: 'Threat Incidents by Severity', color: '#cbd5e1', font: { size: 11 } }
            }
        }
    });

    threatChartInstance = new Chart(threatCtx, {
        type: 'bar',
        data: {
            labels: ['SQLi', 'BruteForce', 'BOLA', 'Spam', 'RateLimit'],
            datasets: [{
                label: 'Alert Count',
                data: [0, 0, 0, 0, 0],
                backgroundColor: '#6366f1',
                borderRadius: 4
            }]
        },
        options: {
            indexAxis: 'y',
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: { display: false },
                title: { display: true, text: 'Attack Types Blocked', color: '#cbd5e1', font: { size: 11 } }
            },
            scales: {
                x: { ticks: { color: '#64748b', font: { size: 9 } }, grid: { color: '#1e293b' } },
                y: { ticks: { color: '#94a3b8', font: { size: 9 } }, grid: { display: false } }
            }
        }
    });
}

function updateCharts(riskDist, threatTypes) {
    if (riskChartInstance) {
        riskChartInstance.data.datasets[0].data = [
            riskDist.NONE || 0,
            riskDist.LOW || 0,
            riskDist.MEDIUM || 0,
            riskDist.HIGH || 0
        ];
        riskChartInstance.update();
    }
    
    if (threatChartInstance) {
        threatChartInstance.data.datasets[0].data = [
            threatTypes.SQL_INJECTION || 0,
            threatTypes.BRUTE_FORCE || 0,
            threatTypes.BOLA || 0,
            threatTypes.SPAM || 0,
            threatTypes.RATE_LIMIT || 0
        ];
        threatChartInstance.update();
    }
}

// Render rolling logs table
function renderAuditLogs(logs) {
    const tbody = document.getElementById('audit-log-tbody');
    tbody.innerHTML = '';
    
    if (logs.length === 0) {
        tbody.innerHTML = `<tr><td colspan="5" class="p-6 text-center text-slate-600">No events matched the selection criteria.</td></tr>`;
        return;
    }
    
    logs.forEach(log => {
        let badgeColor = "bg-slate-800 text-slate-400";
        if (log.threat_level === 'LOW') badgeColor = "bg-blue-950 text-blue-400 border border-blue-900/40";
        else if (log.threat_level === 'MEDIUM') badgeColor = "bg-amber-950 text-amber-400 border border-amber-900/40";
        else if (log.threat_level === 'HIGH') badgeColor = "bg-rose-950 text-rose-400 border border-rose-900/40";
        
        const timestamp = new Date(log.timestamp).toLocaleTimeString();
        
        const row = document.createElement('tr');
        row.className = "hover:bg-slate-850/40 transition-colors border-b border-slate-900";
        row.innerHTML = `
            <td class="p-3 text-slate-500 font-mono text-[10px]">${timestamp}</td>
            <td class="p-3 font-semibold text-slate-300">
                <div class="truncate max-w-[120px]" title="${log.ip_address}">${log.ip_address}</div>
                <div class="text-[10px] text-slate-500 font-normal">@${log.username || 'anon'}</div>
            </td>
            <td class="p-3 text-slate-400 font-medium">
                <span class="block max-w-[280px] truncate" title="${log.action}">${log.action}</span>
                <span class="block text-[9px] text-slate-500 mt-1">${log.threat_type || log.security_tag || 'NORMAL'}</span>
            </td>
            <td class="p-3 font-mono text-[10px]">
                <span class="text-indigo-400">${log.method}</span> 
                <span class="text-slate-500">${log.endpoint}</span>
            </td>
            <td class="p-3 text-right">
                <span class="px-2 py-0.5 rounded text-[9px] font-bold ${badgeColor}">${log.threat_level}</span>
            </td>
        `;
        tbody.appendChild(row);
    });
}

// Global API Request Helper
async function apiRequest(path, method = 'GET', body = null) {
    const headers = {
        'Content-Type': 'application/json'
    };
    if (state.token) {
        headers['Authorization'] = `Bearer ${state.token}`;
    }
    
    const options = { method, headers };
    if (body) {
        options.body = JSON.stringify(body);
    }
    
    try {
        const response = await fetch(path, options);
        const errorData = !response.ok ? await response.json().catch(() => ({})) : {};

        // Handle rate limit/blocked or standard error pages
        if (response.status === 403 || response.status === 401) {
            const data = errorData || {};
            if (response.status === 403) {
                const message = data.detail || 'Forbidden request';
                if (data.blocked_ip) {
                    showAlert('IP Address Blocked', `${message}\n${data.blocked_ip.ip_address} blocked until ${data.blocked_ip.expires_at}`, 'error');
                } else {
                    showAlert('Forbidden', message, 'error');
                }
            }
            if (response.status === 401) {
                // Wipe token if token expired
                logout();
            }
        }
        
        if (!response.ok) {
            throw { status: response.status, detail: errorData.detail || 'API request failed', blocked_ip: errorData.blocked_ip };
        }
        
        return await response.json();
    } catch (err) {
        if (err.blocked_ip) {
            showAlert('IP Address Blocked', `Blocked IP: ${err.blocked_ip.ip_address} until ${err.blocked_ip.expires_at}`, 'error');
        }
        throw err;
    }
}

// UI Notification Banner
function showAlert(title, msg, type = 'info') {
    const banner = document.getElementById('alert-banner');
    const iconContainer = document.getElementById('alert-icon');
    const titleEl = document.getElementById('alert-title');
    const msgEl = document.getElementById('alert-msg');
    
    titleEl.innerText = title;
    msgEl.innerText = msg;
    
    banner.className = "fixed top-4 right-4 z-50 transform transition-transform duration-300 ease-out flex items-center p-4 rounded-xl border shadow-2xl max-w-sm";
    
    if (type === 'error') {
        banner.classList.add("bg-rose-950", "border-rose-800", "text-rose-200");
        iconContainer.innerHTML = `<i data-lucide="shield-alert" class="w-6 h-6 text-rose-400"></i>`;
    } else if (type === 'warning') {
        banner.classList.add("bg-amber-950", "border-amber-800", "text-amber-200");
        iconContainer.innerHTML = `<i data-lucide="alert-triangle" class="w-6 h-6 text-amber-400"></i>`;
    } else {
        banner.classList.add("bg-blue-950", "border-blue-800", "text-blue-200");
        iconContainer.innerHTML = `<i data-lucide="info" class="w-6 h-6 text-blue-400"></i>`;
    }
    
    lucide.createIcons();
    banner.classList.remove('hidden');
    // Animate slide-in
    setTimeout(() => {
        banner.classList.remove('translate-x-72');
    }, 10);
    
    // Auto-hide after 5 seconds
    setTimeout(hideAlert, 5000);
}

function hideAlert() {
    const banner = document.getElementById('alert-banner');
    banner.classList.add('translate-x-72');
    setTimeout(() => {
        banner.classList.add('hidden');
    }, 300);
}

// Toggle login vs register view
function toggleAuthTab(tab) {
    state.authTab = tab;
    
    const tabLogin = document.getElementById('tab-login');
    const tabRegister = document.getElementById('tab-register');
    const registerFields = document.getElementById('register-fields');
    const submitBtn = document.getElementById('auth-submit-btn');
    
    if (tab === 'login') {
        tabLogin.className = "flex-1 py-2 rounded-md text-sm font-medium bg-blue-600 text-white";
        tabRegister.className = "flex-1 py-2 rounded-md text-sm font-medium text-slate-400 hover:text-slate-200";
        registerFields.classList.add('hidden');
        submitBtn.innerText = "Login";
    } else {
        tabLogin.className = "flex-1 py-2 rounded-md text-sm font-medium text-slate-400 hover:text-slate-200";
        tabRegister.className = "flex-1 py-2 rounded-md text-sm font-medium bg-blue-600 text-white";
        registerFields.classList.remove('hidden');
        submitBtn.innerText = "Register";
    }
}

// Handle login/registration forms
async function handleAuthSubmit(e) {
    e.preventDefault();
    
    const username = document.getElementById('auth-username').value;
    const password = document.getElementById('auth-password').value;
    
    try {
        if (state.authTab === 'login') {
            const res = await apiRequest('/api/auth/login', 'POST', { username, password });
            localStorage.setItem('safeconnect_token', res.access_token);
            state.token = res.access_token;
            showAlert('Success', 'Logged in successfully!', 'info');
        } else {
            const displayName = document.getElementById('auth-displayname').value;
            const bio = document.getElementById('auth-bio').value;
            
            await apiRequest('/api/auth/register', 'POST', { username, password, display_name: displayName, bio });
            // Swap to login flow
            showAlert('Registered', 'Registration complete. Please login.', 'info');
            toggleAuthTab('login');
            return;
        }
        
        bootstrapUserSession();
    } catch (err) {
        showAlert('Authentication Failed', err.detail || 'Check credentials and retry.', 'error');
    }
}

// Load logged-in user details
async function bootstrapUserSession() {
    try {
        const myProfile = await apiRequest('/api/social/profile/me', 'GET');
        state.user = myProfile;
        
        // Show App UI
        document.getElementById('auth-section').classList.add('hidden');
        document.getElementById('app-section').classList.remove('hidden');
        document.getElementById('logout-btn').classList.remove('hidden');
        
        // Render headers
        document.getElementById('user-avatar').src = myProfile.avatar_url;
        document.getElementById('my-post-avatar').src = myProfile.avatar_url;
        document.getElementById('user-displayname').innerText = myProfile.display_name || myProfile.username;
        document.getElementById('user-username').innerText = `@${myProfile.username}`;
        
        if (myProfile.is_admin) {
            document.getElementById('user-badge').classList.remove('hidden');
        } else {
            document.getElementById('user-badge').classList.add('hidden');
        }
        
        // Populate profile page form
        document.getElementById('profile-display-name').value = myProfile.display_name || '';
        document.getElementById('profile-bio').value = myProfile.bio || '';
        document.getElementById('profile-is-private').checked = myProfile.is_private;
        
        // Clear background tasks and start authenticated loops
        clearPolling();
        startPublicPolling();
        startAuthPolling();
        
        // Default View Load
        showAppTab('feed');
        
    } catch (err) {
        logout();
    }
}

function showLoggedOutView() {
    state.user = null;
    state.token = null;
    document.getElementById('auth-section').classList.remove('hidden');
    document.getElementById('app-section').classList.add('hidden');
    document.getElementById('logout-btn').classList.add('hidden');
    clearPolling();
    startPublicPolling();
}

function logout() {
    localStorage.removeItem('safeconnect_token');
    showLoggedOutView();
}

// Navigation Tabs in Social Client app
function showAppTab(tab) {
    state.currentAppTab = tab;
    
    // Set tabs visually
    const tabs = ['feed', 'chat', 'profile'];
    tabs.forEach(t => {
        const el = document.getElementById(`tab-app-${t}`);
        const section = document.getElementById(`subtab-${t}`);
        if (t === tab) {
            el.className = "px-3 py-1.5 rounded-md text-xs font-semibold bg-slate-800 text-white transition-all";
            section.classList.remove('hidden');
        } else {
            el.className = "px-3 py-1.5 rounded-md text-xs font-semibold text-slate-400 hover:text-slate-200 transition-all";
            section.classList.add('hidden');
        }
    });
    
    if (tab === 'feed') {
        loadFeed();
        loadStories();
    } else if (tab === 'chat') {
        fetchConversations();
        document.getElementById('chat-empty-state').classList.remove('hidden');
        document.getElementById('chat-active-state').classList.add('hidden');
        state.selectedConversation = null;
    } else if (tab === 'profile') {
        fetchPendingRequests();
    }
}

// SIMULATE IMAGE UPLOAD
function triggerSimulatedImage() {
    const seed = Math.floor(Math.random() * 1000);
    state.simulatedImageUrl = `https://picsum.photos/seed/${seed}/500/350`;
    document.getElementById('image-upload-indicator').innerText = "Image Uploaded ✓";
    document.getElementById('image-upload-indicator').classList.remove('text-slate-400');
    document.getElementById('image-upload-indicator').classList.add('text-emerald-400');
}

// SUBMIT NEW POST
async function submitPost() {
    const content = document.getElementById('new-post-content').value;
    if (!content.trim()) return;
    
    try {
        await apiRequest('/api/social/posts/create', 'POST', {
            content,
            image_url: state.simulatedImageUrl
        });
        
        // Reset inputs
        document.getElementById('new-post-content').value = '';
        state.simulatedImageUrl = null;
        document.getElementById('image-upload-indicator').innerText = "Simulate Image";
        document.getElementById('image-upload-indicator').className = "text-slate-400 hover:text-blue-400 transition-colors";
        
        showAlert('Success', 'Post published to feed!', 'info');
        loadFeed();
    } catch (err) {
        showAlert('Rate Limit Exceeded', err.detail || 'Spam engine blocked post creation.', 'warning');
    }
}

// LOAD FEED
async function loadFeed() {
    try {
        const posts = await apiRequest('/api/social/feed', 'GET');
        const container = document.getElementById('posts-container');
        container.innerHTML = '';
        
        if (posts.length === 0) {
            container.innerHTML = `
                <div class="text-center p-8 bg-slate-950 rounded-xl border border-slate-800 text-slate-500">
                    <i data-lucide="layout-grid" class="w-8 h-8 mx-auto mb-2 text-slate-700"></i>
                    <p class="text-xs">Your feed is empty. Follow users or search profiles!</p>
                </div>
            `;
            lucide.createIcons();
            return;
        }
        
        posts.forEach(post => {
            const isLikedClass = post.is_liked ? "text-rose-500 fill-rose-500" : "text-slate-400 hover:text-rose-500";
            const likesText = `${post.likes_count} ${post.likes_count === 1 ? 'like' : 'likes'}`;
            const timeAgo = new Date(post.created_at).toLocaleDateString();
            
            // Build comments markup
            let commentsMarkup = '';
            post.comments.forEach(c => {
                commentsMarkup += `
                    <div class="text-[11px] text-slate-400 mt-1.5 flex gap-1.5 items-start">
                        <strong class="text-slate-300">@${c.user.username}:</strong>
                        <span>${c.content}</span>
                    </div>
                `;
            });
            
            const card = document.createElement('div');
            card.className = "bg-slate-950 rounded-xl border border-slate-800 overflow-hidden";
            card.innerHTML = `
                <!-- Author Header -->
                <div class="p-3 flex items-center gap-2.5 bg-slate-900/35 border-b border-slate-900">
                    <img src="${post.author.avatar_url}" class="w-7 h-7 rounded-full bg-slate-850">
                    <div>
                        <div class="flex items-center gap-1.5">
                            <span class="text-xs font-semibold text-white hover:underline cursor-pointer">@${post.author.username}</span>
                            ${post.author.is_private ? `<i data-lucide="lock" class="w-3 h-3 text-slate-500"></i>` : ''}
                        </div>
                        <span class="text-[9px] text-slate-500">${timeAgo}</span>
                    </div>
                </div>
                
                <!-- Content Body -->
                <div class="p-4 space-y-3">
                    <p class="text-xs text-slate-200 leading-relaxed">${post.content}</p>
                    ${post.image_url ? `<img src="${post.image_url}" class="w-full rounded-lg max-h-72 object-cover border border-slate-900 mt-2">` : ''}
                </div>
                
                <!-- Action Controls -->
                <div class="px-4 py-2 border-t border-slate-900 flex items-center gap-4 bg-slate-900/10">
                    <button onclick="likePost(${post.id})" class="flex items-center gap-1.5 text-xs ${isLikedClass} transition-colors">
                        <i data-lucide="heart" class="w-4 h-4"></i>
                        <span>${likesText}</span>
                    </button>
                </div>
                
                <!-- Comments Section -->
                <div class="p-4 bg-slate-950 border-t border-slate-900 space-y-3">
                    <div class="space-y-1">
                        ${commentsMarkup || '<p class="text-[10px] text-slate-600">No comments yet.</p>'}
                    </div>
                    
                    <!-- Write Comment form -->
                    <form onsubmit="commentPost(event, ${post.id})" class="flex gap-2 mt-2 pt-2 border-t border-slate-900/60">
                        <input type="text" placeholder="Add a comment..." class="flex-grow bg-slate-900 border border-slate-900 rounded-lg px-2.5 py-1 text-[11px] text-white focus:outline-none focus:border-blue-500">
                        <button type="submit" class="text-blue-500 hover:text-blue-400 text-[11px] font-semibold">Post</button>
                    </form>
                </div>
            `;
            container.appendChild(card);
        });
        
        lucide.createIcons();
    } catch (err) {
        console.error("Failed to load feed:", err);
    }
}

// TOGGLE LIKE
async function likePost(postId) {
    try {
        await apiRequest(`/api/social/posts/${postId}/like`, 'POST');
        loadFeed();
    } catch (err) {
        showAlert('Access Denied', err.detail || 'BOLA Block: Cannot like posts of users you do not follow.', 'error');
    }
}

// POST COMMENT
async function commentPost(e, postId) {
    e.preventDefault();
    const input = e.target.querySelector('input');
    const content = input.value;
    if (!content.trim()) return;
    
    try {
        await apiRequest(`/api/social/posts/${postId}/comment`, 'POST', { content });
        input.value = '';
        loadFeed();
    } catch (err) {
        if (err.status === 429) {
            showAlert('Spam Limit Triggered', err.detail || 'Spam engine blocked comment.', 'warning');
        } else {
            showAlert('Access Denied', err.detail || 'BOLA Block: Unauthorized access.', 'error');
        }
    }
}

// STORIES lifecycle
async function createStory() {
    try {
        await apiRequest('/api/social/stories/create', 'POST', {});
        showAlert('Success', 'Story published for 24 hours!', 'info');
        loadStories();
    } catch (err) {
        showAlert('Blocked', 'Rate limits exceeded.', 'error');
    }
}

async function loadStories() {
    try {
        const stories = await apiRequest('/api/social/stories', 'GET');
        const container = document.getElementById('stories-container');
        container.innerHTML = '';
        
        stories.forEach(story => {
            const activeStory = document.createElement('div');
            activeStory.className = "flex flex-col items-center flex-shrink-0 cursor-pointer";
            activeStory.innerHTML = `
                <div class="w-14 h-14 rounded-full p-[2px] bg-gradient-to-tr from-yellow-500 via-pink-500 to-purple-600 flex items-center justify-center">
                    <img src="${story.user.avatar_url}" class="w-full h-full rounded-full border-2 border-slate-950 bg-slate-900">
                </div>
                <span class="text-[10px] text-slate-300 mt-1 max-w-[60px] truncate">@${story.user.username}</span>
            `;
            container.appendChild(activeStory);
        });
    } catch (err) {
        console.error("Failed to load stories:", err);
    }
}

// USER SEARCH & FRIENDSlifecycle
async function handleFriendSearch() {
    const q = document.getElementById('friend-search-input').value;
    const container = document.getElementById('search-results-section');
    const list = document.getElementById('search-results-list');
    
    if (q.trim().length === 0) {
        container.classList.add('hidden');
        return;
    }
    
    try {
        const results = await apiRequest(`/api/social/users/search?q=${q}`, 'GET');
        list.innerHTML = '';
        container.classList.remove('hidden');
        
        if (results.length === 0) {
            list.innerHTML = `<p class="text-[10px] text-slate-500 p-2">No users found.</p>`;
            return;
        }
        
        results.forEach(u => {
            // Avoid listing myself
            if (u.id === state.user.id) return;
            
            const card = document.createElement('div');
            card.className = "flex items-center justify-between p-2 rounded-lg bg-slate-900/40 hover:bg-slate-900 border border-slate-900/50 transition-colors";
            card.innerHTML = `
                <div class="flex items-center gap-2 truncate">
                    <img src="${u.avatar_url}" class="w-6 h-6 rounded-full">
                    <div class="truncate">
                        <h5 class="text-xs font-semibold text-white leading-none">@${u.username}</h5>
                        <span class="text-[9px] text-slate-500">${u.display_name}</span>
                    </div>
                </div>
                <button onclick="followUser(${u.id})" class="bg-blue-600/80 hover:bg-blue-600 text-white font-semibold text-[10px] px-2.5 py-1 rounded transition-colors">
                    Follow
                </button>
            `;
            list.appendChild(card);
        });
    } catch (err) {
        console.error("Search failed:", err);
    }
}

async function followUser(userId) {
    try {
        const res = await apiRequest(`/api/social/follow/request/${userId}`, 'POST');
        showAlert('Success', res.message, 'info');
        document.getElementById('friend-search-input').value = '';
        document.getElementById('search-results-section').classList.add('hidden');
        fetchConversations();
    } catch (err) {
        showAlert('Error', 'Failed to send follow request', 'error');
    }
}

// CHAT CONVERSATIONS
async function fetchConversations() {
    try {
        const convs = await apiRequest('/api/social/chat/conversations', 'GET');
        const container = document.getElementById('chat-list');
        container.innerHTML = '';
        
        if (convs.length === 0) {
            container.innerHTML = `<p class="text-[10px] text-slate-600 text-center py-4">No active conversations.<br/>Follow and accept requests to chat!</p>`;
            return;
        }
        
        convs.forEach(c => {
            // Determine who the peer user is
            const peer = c.user1.id === state.user.id ? c.user2 : c.user1;
            const lastMsg = c.last_message ? c.last_message.content : 'No messages yet';
            const isSelected = state.selectedConversation && state.selectedConversation.id === c.id;
            const selectedClass = isSelected ? "bg-slate-850 border-slate-700 text-white" : "bg-slate-950 border-slate-900 hover:bg-slate-900/60";
            
            const card = document.createElement('div');
            card.className = `flex items-center gap-2.5 p-2.5 rounded-xl border transition-all cursor-pointer ${selectedClass}`;
            card.onclick = () => openChatThread(c.id, peer);
            card.innerHTML = `
                <img src="${peer.avatar_url}" class="w-8 h-8 rounded-full border border-slate-800">
                <div class="flex-1 min-w-0">
                    <h5 class="text-xs font-semibold truncate">@${peer.username}</h5>
                    <p class="text-[10px] text-slate-500 truncate mt-0.5">${lastMsg}</p>
                </div>
            `;
            container.appendChild(card);
        });
    } catch (err) {
        console.error("Failed to load chat conversations:", err);
    }
}

function openChatThread(convId, peer) {
    state.selectedConversation = { id: convId, user: peer };
    
    // Switch views
    document.getElementById('chat-empty-state').classList.add('hidden');
    document.getElementById('chat-active-state').classList.remove('hidden');
    
    // Header
    document.getElementById('chat-target-avatar').src = peer.avatar_url;
    document.getElementById('chat-target-name').innerText = `@${peer.username} (${peer.display_name})`;
    
    fetchConversations();
    fetchChatHistory(convId);
}

async function fetchChatHistory(convId) {
    try {
        const messages = await apiRequest(`/api/social/chat/history/${convId}`, 'GET');
        const container = document.getElementById('chat-messages');
        const wasScrolledDown = container.scrollHeight - container.clientHeight <= container.scrollTop + 50;
        
        container.innerHTML = '';
        
        messages.forEach(m => {
            const isMe = m.sender_id === state.user.id;
            const containerClass = isMe ? "justify-end" : "justify-start";
            const bubbleClass = isMe ? "bg-blue-600 text-white rounded-br-none" : "bg-slate-850 text-slate-200 rounded-bl-none";
            const timeStr = new Date(m.created_at).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
            
            const row = document.createElement('div');
            row.className = `flex ${containerClass}`;
            row.innerHTML = `
                <div class="max-w-[75%]">
                    <div class="px-3 py-1.5 rounded-xl text-xs ${bubbleClass} leading-relaxed shadow-sm">
                        ${m.content}
                    </div>
                    <span class="block text-[8px] text-slate-600 mt-0.5 ${isMe ? 'text-right' : ''}">${timeStr}</span>
                </div>
            `;
            container.appendChild(row);
        });
        
        // Auto-scroll down on new messages
        if (wasScrolledDown || container.innerHTML === '') {
            container.scrollTop = container.scrollHeight;
        }
    } catch (err) {
        showAlert('BOLA Trap Triggered', err.detail || 'BOLA Block: Cannot query unauthorized chat histories.', 'error');
        showAppTab('feed');
    }
}

async function sendChatMessage(e) {
    e.preventDefault();
    if (!state.selectedConversation) return;
    
    const input = document.getElementById('chat-message-input');
    const content = input.value;
    if (!content.trim()) return;
    
    try {
        await apiRequest(`/api/social/chat/send/${state.selectedConversation.user.id}`, 'POST', { content });
        input.value = '';
        fetchChatHistory(state.selectedConversation.id);
        fetchConversations();
    } catch (err) {
        if (err.status === 429) {
            showAlert('Mass Messaging Triggered', err.detail || 'Slow down your chats.', 'warning');
        } else {
            showAlert('BOLA Block', err.detail || 'BOLA Block: Conversation not allowed.', 'error');
        }
    }
}

// PROFILE UPDATES & REQUESTS
async function updateProfileSettings() {
    const displayName = document.getElementById('profile-display-name').value;
    const bio = document.getElementById('profile-bio').value;
    const isPrivate = document.getElementById('profile-is-private').checked;
    
    try {
        const updated = await apiRequest('/api/social/profile/update', 'PUT', {
            display_name: displayName,
            bio,
            is_private: isPrivate
        });
        state.user = updated;
        showAlert('Saved', 'Profile settings updated.', 'info');
        bootstrapUserSession();
    } catch (err) {
        showAlert('Error', 'Failed to update profile', 'error');
    }
}

async function fetchPendingRequests() {
    try {
        const reqs = await apiRequest('/api/social/follow/pending', 'GET');
        const badge = document.getElementById('requests-badge');
        const container = document.getElementById('pending-requests-list');
        
        badge.innerText = reqs.length;
        container.innerHTML = '';
        
        if (reqs.length === 0) {
            container.innerHTML = `<p class="text-[10px] text-slate-600 text-center py-2">No pending follow requests.</p>`;
            return;
        }
        
        reqs.forEach(r => {
            const card = document.createElement('div');
            card.className = "flex items-center justify-between p-2 rounded-lg bg-slate-900 border border-slate-850";
            card.innerHTML = `
                <span class="text-xs font-semibold text-white">@${r.sender.username}</span>
                <div class="flex gap-2">
                    <button onclick="handleRequestAction(${r.id}, 'accept')" class="bg-emerald-600 hover:bg-emerald-500 text-white font-bold text-[10px] px-2 py-1 rounded">Accept</button>
                    <button onclick="handleRequestAction(${r.id}, 'reject')" class="bg-rose-950 hover:bg-rose-900 text-rose-400 border border-rose-800 font-bold text-[10px] px-2 py-1 rounded">Reject</button>
                </div>
            `;
            container.appendChild(card);
        });
    } catch (err) {
        console.error("Failed to load requests:", err);
    }
}

async function handleRequestAction(reqId, action) {
    try {
        const endpoint = action === 'accept' ? `/api/social/follow/accept/${reqId}` : `/api/social/follow/reject/${reqId}`;
        const res = await apiRequest(endpoint, 'POST');
        showAlert('Updated', res.message, 'info');
        fetchPendingRequests();
        fetchConversations();
    } catch (err) {
        showAlert('Error', 'Failed to complete request operation', 'error');
    }
}

// ATTACK SIMULATOR CORE (Phase 9)
async function triggerAttack(type) {
    showAlert('Simulation Launching', `Executing automated '${type}' attack simulation script...`, 'info');
    
    try {
        const res = await apiRequest(`/api/simulator/${type}`, 'POST');
        
        // Custom popup breakdown summarizing logs
        if (type === 'spam') {
            const blocked = res.results.filter(r => r.status_code === 429).length;
            showAlert('Attack Terminated', `Spam simulation finished: ${blocked} of 5 payloads were throttled/blocked.`, blocked > 0 ? 'warning' : 'info');
        } else if (type === 'brute-force') {
            const blocked = res.results.filter(r => r.status_code === 403).length;
            showAlert('Brute-force Locked', `Brute-force simulation finished. IP has been blocked by Security Gateway.`, 'error');
        } else if (type === 'bola') {
            showAlert('BOLA Alert Tripped', `BOLA Access Attempt: Request was blocked with 403 Forbidden and logged.`, 'error');
        } else if (type === 'sqli') {
            showAlert('SQL Injection Shielded', `SQLi payload identified! Intercepted by filter with 400 Bad Request.`, 'error');
        }
        
        refreshDashboard();
    } catch (err) {
        showAlert('Blocked', 'Your client is blocked or rate limited.', 'error');
    }
}

async function resetSimulator() {
    try {
        await apiRequest('/api/simulator/reset-blocks', 'POST');
        showAlert('System Reset', 'All simulation IP blocks cleared successfully.', 'info');
        refreshDashboard();
    } catch (err) {
        showAlert('Error', 'Failed to reset simulator', 'error');
    }
}
