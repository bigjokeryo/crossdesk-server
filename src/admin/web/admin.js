    const chinese = {
      "Risk controls": "风控管理",
      "Restrict password attempts by source. Signature logins and existing sessions stay available.": "按来源限制密码尝试。签名登录与已有会话不受影响。",
      "Controller ID": "控制端 ID",
      "Source → destination": "来源 → 连接目标",
      "Matching records": "匹配记录",
      "Restricted now": "正在限制",
      "Manual rules": "手动规则",
      "Add restriction": "添加限制",
      "Source IP": "来源 IP",
      "Target": "对象",
      "Duration": "限制时长",
      "Reason (optional)": "备注（可选）",
      "Controller ID or IP": "控制端 ID 或 IP 地址",
      "1 minute": "1 分钟",
      "15 minutes": "15 分钟",
      "1 hour": "1 小时",
      "4 hours": "4 小时",
      "24 hours": "24 小时",
      "7 days": "7 天",
      "30 days": "30 天",
      "Risk records": "风控记录",
      "Search controller, destination or IP": "搜索控制端、连接目标或 IP",
      "All types": "全部类型",
      "Rule source": "规则来源",
      "All records": "全部记录",
      "Automatic records": "自动记录",
      "Failures / threshold": "失败计数 / 阈值",
      "Remaining wait": "剩余等待",
      "Reason": "备注",
      "Device login": "设备登录",
      "Remote connection": "远程连接",
      "Member query": "成员查询",
      "Initial device key binding": "首次设备密钥绑定",
      "Unknown operation": "未知操作",
      "Password verification failed": "密码验证失败",
      "Password verification failed: {operations}": "密码验证失败：{operations}",
      "Manual restriction": "手动限制",
      "Automatic cooldown": "自动冷却",
      "Observing": "观察中",
      "Clear restriction": "解除限制",
      "Clear record": "清除记录",
      "No matching risk records": "暂无匹配的风控记录",
      "Restriction saved.": "限制已保存。",
      "Restriction cleared. New failures can trigger limits again.": "已解除该对象的限制。新的失败仍可能触发限流。",
      "Invalid controller ID or IP address.": "请输入有效的设备 ID 或 IP 地址。",
      "Invalid restriction duration or reason.": "限制时长或备注不符合要求。",
      "Unable to save the rule. The rule limit may have been reached.": "规则保存失败，可能已达到规则数量上限。",
      "Unable to load or update risk controls. Refresh and retry.": "风控数据加载或更新失败，请刷新后重试。",
      "Ends at {time}": "到期时间：{time}",

      'Accounts': '账号管理',
      'Server account login. After accounts exist, devices must log in with an account before they appear online or can use the signaling service.': '服务端账号登录。创建账号后，设备需先通过账号登录才会显示在线并可使用信令服务。',
      'Create account': '创建账号',
      'Username': '用户名',
      'Password': '密码',
      'Bound devices': '绑定设备',
      'Created': '创建时间',
      'Account list': '账号列表',
      'No accounts yet': '暂无账号',
      'Username: 3-32 lowercase letters, digits, dots, underscores or dashes. Password: 8-128 characters with both letters and digits.': '用户名：3-32 位小写字母、数字、点、下划线或短横线。密码：8-128 位，需同时包含字母和数字。',
      'Invalid account name or password.': '账号名或密码不符合要求。',
      'This account already exists.': '该账号已存在。',
      'This account does not exist.': '该账号不存在。',
      'Unable to load or update accounts. Refresh and retry.': '账号加载或更新失败，请刷新后重试。',
      'Account created.': '账号已创建。',
      'Password reset.': '密码已重置。',
      'Account deleted.': '账号已删除。',
      'Reset password': '重置密码',
      'Delete': '删除',
      'Show password': '显示密码',
      'Hide password': '隐藏密码',
      'New password': '新密码',
      'Set a new password for {username}': '为 {username} 设置新密码',
      'Confirm': '确认',
      'Cancel': '取消',
      'Delete account {username}? Its devices will be unbound.': '删除账号 {username}？其设备将被解绑。',
      'Not available for accounts created before this version.': '该账号创建于旧版本，密码不可显示。',

      'Contacts': '通讯录',
      'Device': '设备',
      'Relation': '关系',
      'Bound': '绑定',
      'Visited': '来访',
      'Alias': '别名',
      'Group': '分组',
      'First seen': '首次出现',
      'Last connected': '最近连接',
      'Online': '在线',
      'Offline': '离线',
      'Save': '保存',
      'Remove': '移除',
      'Back to accounts': '返回账号列表',
      'No contacts yet': '暂无通讯录记录',
      'Bound devices open a device; visited devices were talked to. Alias and group are plain text, at most 32 bytes.': '绑定设备指该账号名下的设备；来访设备指与其远程控制过的设备。别名与分组为纯文本，最多 32 字节。',
      'Contact saved.': '已保存。',
      'Bound device removed and revoked.': '绑定设备已移除并撤销登录。',
      'Visited device removed.': '来访记录已移除。',
      'Remove bound device {device}? This unbinds it, clears its login key, reconnect credential and captcha ticket, and disconnects it.': '移除绑定设备 {device}？将解绑该设备，清除其登录密钥、重连凭据与验证码票据，并断开其连接。',
      'Remove visited device {device} from this address book?': '从通讯录移除来访设备 {device}？',
      'Unable to load or update contacts. Refresh and retry.': '通讯录加载或更新失败，请刷新后重试。',

      'Announcements': '公告管理',
      'New announcement': '新建公告', 'Edit announcement': '编辑公告',
      'Published announcements reach all clients. Editing or republishing makes them unread again.': '公告发布后下发到所有客户端。修改或重新发布后，客户端会重新显示为未读。',
      'Title': '标题', 'Content': '正文', 'Publish': '发布公告',
      'Refresh': '刷新',
      'Save draft': '保存草稿', 'Withdraw and save draft': '撤回并保存草稿',
      'Published': '已发布', 'Draft': '草稿', 'No announcements': '暂无公告',
      'Plain text. Title up to 240 UTF-8 bytes; content up to 8000 bytes.': '支持纯文本。标题最多 240 字节，正文最多 8000 字节（一个中文通常占 3 字节）。',
      'Announcement saved.': '公告已保存。',
      'Delete announcement': '删除公告',
      'Delete this announcement? This cannot be undone.': '确定删除这条公告吗？删除后无法恢复。',
      'Announcement deleted.': '公告已删除。',
      'Announcement changed or was deleted elsewhere. Refresh and select it again.': '公告已被其他管理员修改或删除，请刷新并重新选择。',
      'Announcement text is empty or exceeds the byte limit.': '公告内容为空或超过字节数限制。',
      'Unable to load, save or delete announcements. Please retry.': '加载、保存或删除公告失败，请重试。',
      'Skip to content': '跳转到主要内容',
      'Administration': '服务端管理',
      'Main navigation': '主要导航',
      'Overview': '运行概览',
      'Data management': '数据管理',
      'About': '关于',
      'Device registration, client presence and remote session services for CrossDesk.': '为 CrossDesk 提供设备注册、在线状态和远程会话服务。',
      'Server version': '服务端版本',
      'License': '开源许可证',
      'Project resources': '项目资源',
      'Source code': '源代码',
      'Documentation': '使用文档',
      'Report an issue': '问题反馈',
      'Desktop client': '桌面客户端',
      'Type': '类型',
      'Platform': '平台',
      'Version': '版本',
      'Client platform': '客户端平台',
      'Client version': '客户端版本',
      'All platforms': '全部平台',
      'All versions': '全部版本',
      'Filters': '筛选',
      'Filters ({count})': '筛选（{count}）',
      'Sort by': '排序',
      'Connection': '在线信息',
      'Control activity': '控制活动',
      'Controlled activity': '被控活动',
      'Host / session': '被控端 / 会话',
      'Host': '被控端',
      'Session {id}': '会话 {id}',
      '{count} participants': '{count} 位参与者',
      '{count} controllers': '{count} 个控制端',
      'Controllers': '控制方',
      'SERVER CONSOLE': '服务端控制台',
      'Loading console…': '正在加载管理控制台…',
      'Sign in with your server administrator account.': '使用服务端管理员账户登录。',
      'Signing in…': '正在登录…',
      'A live view of your clients and remote connections.': '实时掌握客户端在线状态与远程连接情况。',
      'Auto-refresh · 5s': '每 5 秒自动刷新',
      'Refresh failed': '刷新失败，等待重试',
      'PC clients online': '当前在线的电脑客户端',
      'Mobile clients online': '当前在线的 iOS 和安卓客户端',
      'Browser clients online': '当前在线的浏览器客户端',
      'Remote control connections': '当前进行中的远程控制连接',
      'Find clients and inspect their connection activity.': '筛选客户端，查看在线时长与远程连接详情。',
      'Inspect participants and manage ongoing remote sessions.': '查看会话参与者，管理正在进行的远程会话。',
      'Query, export and clean device records': '查询设备记录、导出摘要与清理数据',
      'Durations update every second while this page is visible.': '页面可见时，时长每秒更新。',
      'No matching clients': '没有符合条件的客户端',
      'Try another device ID, client category, platform, version or status filter.': '请尝试其他设备 ID、客户端类型、平台、版本或状态筛选。',
      'No active sessions': '暂无活动会话',
      'Remote sessions will appear here when a connection starts.': '建立远程连接后，会话将显示在这里。',
      'No matching sessions': '没有匹配的会话',
      'Try another session or user ID.': '请尝试其他会话或用户 ID。',
      'Language': '语言',
      'Logout': '退出登录',
      'Admin Login': '管理员登录',
      'Username': '用户名',
      'Password': '密码',
      'Login': '登录',
      'Last refresh:': '最近刷新：',
      'never': '尚未刷新',
      'Refresh lists': '刷新列表',
      'Online devices': '在线设备',
      'PC clients': '电脑客户端',
      'Mobile clients': '移动客户端',
      'Web clients': '网页客户端',
      'CLI clients': 'CLI 客户端',
      'CLI client': 'CLI 客户端',
      'CLI': '命令行端',
      'Active sessions': '活动会话',
      'Client overview': '客户端概览',
      'Beijing time · resets at 00:00': '北京时间 · 每日 00:00 划分',
      'Counting rules': '统计口径',
      'Online now': '当前在线',
      'Active today': '今日日活',
      'Active yesterday': '昨日日活',
      'Current connections': '当前远控连接',
      'Daily activity counts controllers that successfully joined a remote session, including connections continuing past midnight. Merely being online does not count.': '日活统计成功加入远控会话的控制端，跨天持续中的连接计入新一天，仅在线不计入。',
      'PC and mobile controllers count once per device per day. Web and CLI controllers count once per temporary ID; obtaining a new ID can count again. These are client counts, not unique people.': '电脑和移动控制端按设备每天去重；网页和 CLI 控制端按临时 ID 去重，取得新 ID 后可以再次计入。统计的是客户端数量，不等同于实际人数。',
      'Disconnecting does not remove daily activity. Unavailable history is shown as —; collection-day totals are partial. Today and yesterday are retained.': '断开连接后保留当日日活。没有采集记录的日期显示 —，首次采集当天为部分数据。仅保留今日和昨日记录。',
      'Collection started at {time} today · partial data': '今日 {time} 开始采集 · 首日为部分数据',
      'Yesterday contains partial data from the first collection day.': '昨日为首次采集当天，数据不完整。',
      'Recovering: {count}': '恢复中：{count}',
      'Client Presence': '设备在线状态',
      'Search device ID': '搜索设备 ID',
      'Client category': '客户端类型',
      'PC': '电脑',
      'Mobile': '移动端',
      'Web': '网页端',
      'Device sort': '设备排序',
      'Status': '状态',
      'Last seen': '最近活动',
      'Online since': '上线时间',
      'Current online': '本次在线',
      'Device ID': '设备 ID',
      'Toggle sort order': '切换排序方向',
      'ASC': '升序',
      'DESC': '降序',
      'Ascending': '升序',
      'Descending': '降序',
      'Devices per page': '每页设备数',
      'Sessions per page': '每页会话数',
      '10 / page': '10 条 / 页',
      '50 / page': '50 条 / 页',
      '100 / page': '100 条 / 页',
      '200 / page': '200 条 / 页',
      'Device filters': '设备筛选',
      'Online': '在线',
      'Controlled': '被控中',
      'Devices currently being controlled; each device is counted once': '正在被控制的设备，每台设备只计一次',
      'Offline': '离线',
      'All': '全部',
      'Client': '客户端',
      'State': '状态',
      'Detail': '详情',
      'Previous': '上一页',
      'Next': '下一页',
      'Search session or user': '搜索会话或用户',
      'Transmission': '会话',
      'Participants': '参与者',
      'Action': '操作',
      'No records': '暂无记录',
      'Unknown': '未知',
      'Web client': '网页客户端',
      'PC client': '电脑客户端',
      'Mobile client': '移动客户端',
      'Remote': '远控中',
      'Hide': '收起',
      'Details': '详情',
      'Current control': '本次控制',
      'Current controlled': '本次被控',
      'Last offline time': '最近离线时间',
      'Active session': '活动会话',
      'Controlling': '正在控制',
      'Controlled by': '控制方',
      'Disconnect': '断开',
      'Invalid username or password': '用户名或密码错误',
      'Too many login attempts. Try again in {seconds} seconds.': '登录尝试过多，请在 {seconds} 秒后重试。',
      'Connection error': '连接失败，请重试',
      'Failed to disconnect session': '断开会话失败',
      'Failed to log out': '退出登录失败，请重试',
      'controlling {count}': '正在控制 {count} 台设备',
      'Direct': '直连',
      'Relay': '中继',
      'Unreported': '未上报',
      'controlled by {count}': '有 {count} 个控制方',
      'host {id}': '被控端 {id}',
      '{start}-{end} of {total}': '第 {start}-{end} 条，共 {total} 条',
      'Disconnect session {id} for host {host}? Devices stay online.': '确定断开被控端 {host} 的会话 {id}？设备将保持在线。',
      '{days}d {hours}h': '{days}天 {hours}小时',
      '{hours}h {minutes}m': '{hours}小时 {minutes}分',
      '{minutes}m {seconds}s': '{minutes}分 {seconds}秒',
      '{seconds}s': '{seconds}秒'
    };
    const languageStorageKey = 'crossdesk-admin-language';
    let language = (navigator.language || '').toLowerCase().startsWith('zh') ? 'zh' : 'en';
    try {
      const saved = localStorage.getItem(languageStorageKey);
      if (saved === 'zh' || saved === 'en') language = saved;
    } catch (_) {}

    function locale() {
      return language === 'zh' ? 'zh-CN' : 'en-US';
    }

    function t(key, values = {}) {
      const text = language === 'zh' ? (chinese[key] || key) : key;
      return text.replace(/\{(\w+)\}/g, (match, name) => values[name] ?? match);
    }

    function translatePage() {
      document.documentElement.lang = locale();
      updateDocumentTitle();
      document.getElementById('language').value = language;
      for (const attribute of ['text', 'placeholder', 'title', 'aria-label']) {
        const dataAttribute = attribute === 'text' ? 'data-i18n' : `data-i18n-${attribute}`;
        document.querySelectorAll(`[${dataAttribute}]`).forEach(element => {
          const values = attribute === 'text' ? JSON.parse(element.dataset.i18nValues || '{}') : {};
          const value = t(element.getAttribute(dataAttribute), values);
          if (attribute === 'text') element.textContent = value;
          else element.setAttribute(attribute, value);
        });
      }
    }

    function setMessage(id, key, values = {}) {
      const element = document.getElementById(id);
      element.dataset.i18n = key;
      element.dataset.i18nValues = JSON.stringify(values);
      element.textContent = t(key, values);
      if (id === 'refresh-error' && ['', 'Connection error', 'Failed to refresh lists'].includes(key)) {
        const status = document.getElementById('refresh-status');
        status.classList.toggle('failed', Boolean(key));
        status.dataset.i18n = key ? 'Refresh failed' : 'Auto-refresh · 5s';
        const statusText = t(status.dataset.i18n);
        if (status.textContent !== statusText) status.textContent = statusText;
      }
    }

    function setLanguage(value) {
      language = value === 'zh' ? 'zh' : 'en';
      try { localStorage.setItem(languageStorageKey, language); } catch (_) {}
      translatePage();
      updateRefreshTime();
      applyDeviceKindCounts();
      applyDeviceClientFilters();
      renderDevices(currentDevices);
      renderSessions(currentSessions);
      updatePager('devices');
      updatePager('sessions');
      updateLiveDurations();
      renderDataPreview();
      renderAnnouncements();
      renderRisk();
      renderAccounts();
    }

    function updateRefreshTime() {
      document.getElementById('last-refresh').textContent = lastRefreshAt
        ? new Date(lastRefreshAt).toLocaleTimeString(locale()) : t('never');
    }

    const loginView = document.getElementById('login-view');
    const dashboardView = document.getElementById('dashboard-view');
    const logoutButton = document.getElementById('logout');
    const dashboardNav = document.getElementById('dashboard-nav');
    const pagePath = window.location.pathname.replace(/\/$/, '');
    // Sub-page of accounts: the address book of one account, opened through
    // the count link in the accounts list.
    const contactsMatch = pagePath.match(/^\/admin\/accounts\/([a-z0-9_.-]+)\/contacts$/);
    const contactsAccount = contactsMatch ? contactsMatch[1] : '';
    const currentPage = contactsMatch ? 'contacts' : pagePath === '/admin/risk' ? 'risk' : pagePath === '/admin/announcements' ? 'announcements' : pagePath === '/admin/data' ? 'data'
      : pagePath === '/admin/accounts' ? 'accounts' : pagePath === '/admin/about' ? 'about' : 'overview';
    const pageLabels = {risk: 'Risk controls', overview: 'Overview', data: 'Data management', about: 'About', announcements: 'Announcements', accounts: 'Accounts', contacts: 'Contacts'};

    function updateDocumentTitle() {
      const title = loginView.classList.contains('hidden') ? pageLabels[currentPage] : 'Admin Login';
      document.title = `${t(title)} · CrossDesk`;
    }

    const state = {
      devices: {
        limit: 10,
        offset: 0,
        total: 0,
        search: '',
        filter: 'online',
        kind: 'pc',
        platform: '',
        version: '',
        sort: 'status',
        order: 'desc'
      },
      sessions: {limit: 10, offset: 0, total: 0, search: ''}
    };
    const searchTimers = {devices: null, sessions: null};
    const expandedDevices = new Set();
    const disconnectingSessions = new Set();
    let currentDevices = [];
    let devicesCapturedAt = 0;
    let currentSessions = [];
    let deviceKindCounts = null;
    let deviceClientFilters = {platforms: [], versions: []};
    let lastRefreshAt = 0;
    let listTimer = null;
    let durationTimer = null;
    let listRefreshSerial = 0;
    let listRefreshInFlight = false;
    let listRefreshPending = false;
    function showDashboard() {
      document.getElementById('auth-loading').classList.add('hidden');
      loginView.classList.add('hidden');
      dashboardView.classList.remove('hidden');
      logoutButton.classList.remove('hidden');
      dashboardNav.classList.remove('hidden');
      document.querySelectorAll('[data-page]').forEach(page => {
        page.classList.toggle('hidden', page.dataset.page !== currentPage);
      });
      dashboardNav.querySelectorAll('[data-page-link]').forEach(link => {
        if (link.dataset.pageLink === currentPage) link.setAttribute('aria-current', 'page');
        else link.removeAttribute('aria-current');
      });
      document.getElementById('duration-note').classList.toggle('hidden', currentPage !== 'overview');
      document.getElementById('about-server-version').textContent = document.getElementById('server-version').textContent;
      setMessage('dashboard-error', '');
      updateDocumentTitle();
      if (currentPage === 'announcements') loadAnnouncements();
      if (currentPage === 'accounts') loadAccounts();
      if (currentPage === 'contacts') { contactsAccountElement(); loadContacts(); }
      if (currentPage === 'risk') { loadRisk(); if (!listTimer) listTimer = setInterval(loadRisk, 5000); }
      if (currentPage === 'overview') {
        refreshLists();
        if (!listTimer) listTimer = setInterval(refreshLists, 5000);
        if (!durationTimer) durationTimer = setInterval(updateLiveDurations, 1000);
      }
    }

    function showLogin(message, values = {}) {
      document.getElementById('auth-loading').classList.add('hidden');
      resetDeviceData();
      expandedDevices.clear();
      ++riskSerial; riskItems = []; riskOffset = 0; riskTotal = 0; riskStale = true;
      riskElement('form').reset();
      for (const id of ['status', 'error']) setMessage(`risk-${id}`, '');
      for (const id of ['total', 'restricted', 'manual']) riskElement(id).textContent = '—';
      renderRisk();
      ++listRefreshSerial;
      listRefreshPending = false;
      dashboardView.classList.add('hidden');
      loginView.classList.remove('hidden');
      logoutButton.classList.add('hidden');
      dashboardNav.classList.add('hidden');
      if (listTimer) clearInterval(listTimer);
      listTimer = null;
      if (durationTimer) clearInterval(durationTimer);
      durationTimer = null;
      setMessage('login-error', message || '', values);
      updateDocumentTitle();
      // Drop any stale puzzle; a fresh one is fetched only once the server
      // actually asks for it, so opening the page costs nobody a challenge.
      captchaReset();
    }

    const captchaPanel = document.getElementById('login-captcha');
    const captchaMaster = document.getElementById('captcha-master');
    const captchaTile = document.getElementById('captcha-tile');
    const captchaStage = document.getElementById('captcha-stage');
    let captchaChallenge = null;
    let captchaTicket = '';
    let captchaSerial = 0;
    let captchaBusy = false;
    let captchaDragging = false;
    let captchaDragStartX = 0;
    let captchaDragOriginX = 0;
    let captchaTileX = 0;

    function captchaReset() {
      ++captchaSerial;
      captchaChallenge = null;
      captchaTicket = '';
      captchaBusy = false;
      captchaDragging = false;
      captchaPanel.classList.add('hidden');
      captchaMaster.removeAttribute('src');
      captchaTile.removeAttribute('src');
      setMessage('captcha-error', '');
      setMessage('captcha-hint', 'Drag the piece into the gap.');
    }

    // The piece is drawn on the master image, at the spot the sidecar reports.
    // That keeps the piece and the gap in one coordinate system, so dragging
    // straight onto the gap is what the server compares against.
    function captchaPlaceTile(x) {
      const challenge = captchaChallenge;
      if (!challenge) return;
      const limit = Math.max(0, challenge.image_width - challenge.tile_width);
      captchaTileX = Math.min(Math.max(Math.round(x), 0), limit);
      captchaTile.style.left = `${captchaTileX}px`;
      captchaTile.style.top = `${challenge.display_y}px`;
      captchaTile.setAttribute('aria-valuenow', String(captchaTileX));
      captchaTile.setAttribute('aria-valuemin', '0');
      captchaTile.setAttribute('aria-valuemax', String(limit));
    }

    async function captchaLoad() {
      const serial = ++captchaSerial;
      captchaChallenge = null;
      captchaTicket = '';
      captchaPanel.classList.add('hidden');
      setMessage('captcha-error', '');
      let response;
      try {
        response = await fetch('/api/captcha/challenge', {
          credentials: 'same-origin',
          cache: 'no-store',
          signal: AbortSignal.timeout(12000)
        });
      } catch (_) {
        return;
      }
      if (serial !== captchaSerial) return;
      if (response.status === 503) {
        // The server runs without a captcha service; nothing to solve.
        captchaPanel.classList.add('hidden');
        return;
      }
      if (!response.ok) {
        captchaPanel.classList.remove('hidden');
        setMessage('captcha-hint', '');
        setMessage('captcha-error', 'Verification service unavailable.');
        return;
      }
      const challenge = await response.json().catch(() => null);
      if (serial !== captchaSerial) return;
      if (!challenge || !challenge.challenge_id || !challenge.master_image) {
        captchaPanel.classList.remove('hidden');
        setMessage('captcha-hint', '');
        setMessage('captcha-error', 'Verification service unavailable.');
        return;
      }
      captchaChallenge = challenge;
      captchaStage.style.width = `${challenge.image_width}px`;
      captchaStage.style.height = `${challenge.image_height}px`;
      captchaMaster.width = challenge.image_width;
      captchaMaster.height = challenge.image_height;
      captchaMaster.src = `data:image/jpeg;base64,${challenge.master_image}`;
      captchaTile.width = challenge.tile_width;
      captchaTile.height = challenge.tile_height;
      captchaTile.src = `data:image/png;base64,${challenge.tile_image}`;
      captchaPlaceTile(challenge.display_x);
      captchaPanel.classList.remove('hidden');
      setMessage('captcha-hint', 'Drag the piece into the gap.');
    }

    async function captchaVerify() {
      const challenge = captchaChallenge;
      if (!challenge || captchaBusy) return;
      captchaBusy = true;
      captchaTile.classList.add('checking');
      setMessage('captcha-error', '');
      setMessage('captcha-hint', 'Checking…');
      try {
        const response = await fetch('/api/captcha/verify', {
          method: 'POST',
          headers: {'Content-Type': 'application/json'},
          credentials: 'same-origin',
          cache: 'no-store',
          signal: AbortSignal.timeout(12000),
          // The server compares against the piece's real position, not the
          // spot it is displayed at.
          body: JSON.stringify({
            challenge_id: challenge.challenge_id,
            value: `${captchaTileX},${challenge.display_y}`
          })
        });
        const result = await response.json().catch(() => ({}));
        if (response.ok && result.ticket) {
          captchaTicket = result.ticket;
          captchaChallenge = null;
          setMessage('captcha-hint', 'Verified.');
          captchaPanel.classList.add('hidden');
          // A ticket is only good for one login attempt, so submit right away.
          document.getElementById('login-form').requestSubmit();
          return;
        }
        setMessage('captcha-hint', '');
        setMessage('captcha-error', response.status === 503
          ? 'Verification service unavailable.'
          : 'The piece did not line up. Try again.');
      } catch (_) {
        setMessage('captcha-hint', '');
        setMessage('captcha-error', 'Verification service unavailable.');
      } finally {
        captchaBusy = false;
        captchaTile.classList.remove('checking');
      }
      // Every answer consumes the challenge, so a retry needs a fresh one.
      if (!captchaTicket) await captchaLoad();
    }

    captchaTile.addEventListener('pointerdown', event => {
      if (!captchaChallenge || captchaBusy) return;
      event.preventDefault();
      captchaDragging = true;
      captchaDragStartX = event.clientX;
      captchaDragOriginX = captchaTileX;
      captchaTile.setPointerCapture(event.pointerId);
      captchaTile.classList.add('dragging');
    });
    captchaTile.addEventListener('pointermove', event => {
      if (!captchaDragging) return;
      event.preventDefault();
      captchaPlaceTile(captchaDragOriginX + event.clientX - captchaDragStartX);
    });
    const endCaptchaDrag = event => {
      if (!captchaDragging) return;
      captchaDragging = false;
      captchaTile.classList.remove('dragging');
      if (captchaTile.hasPointerCapture(event.pointerId)) captchaTile.releasePointerCapture(event.pointerId);
      void captchaVerify();
    };
    captchaTile.addEventListener('pointerup', endCaptchaDrag);
    captchaTile.addEventListener('pointercancel', endCaptchaDrag);
    captchaTile.addEventListener('keydown', event => {
      if (!captchaChallenge || captchaBusy) return;
      const step = event.shiftKey ? 10 : 1;
      if (event.key === 'ArrowLeft') captchaPlaceTile(captchaTileX - step);
      else if (event.key === 'ArrowRight') captchaPlaceTile(captchaTileX + step);
      else if (event.key === 'Enter' || event.key === ' ') {
        event.preventDefault();
        void captchaVerify();
        return;
      } else return;
      event.preventDefault();
    });
    document.getElementById('captcha-refresh').addEventListener('click', () => {
      if (!captchaBusy) void captchaLoad();
    });

    async function login(event) {
      event.preventDefault();
      const button = document.getElementById('login-submit');
      if (button.disabled) return;
      button.disabled = true;
      setMessage('login-submit', 'Signing in…');
      setMessage('login-error', '');
      const payload = {
        username: document.getElementById('username').value,
        password: document.getElementById('password').value
      };
      if (captchaTicket) payload.captcha_ticket = captchaTicket;
      const body = JSON.stringify(payload);
      // The password stays in the box whenever the server asks for a puzzle:
      // solving it submits the form again, and an empty box would fail the
      // second attempt that the user never got to type.
      let keepPassword = false;
      try {
        const response = await fetch('/api/admin/login', {
          method: 'POST',
          headers: {'Content-Type': 'application/json'},
          credentials: 'same-origin',
          signal: AbortSignal.timeout(12000),
          body
        });
        if (response.ok) {
          captchaTicket = '';
          showDashboard();
        }
        else if (response.status === 429) {
          const retryAfter = Number(response.headers.get('Retry-After'));
          const seconds = Number.isFinite(retryAfter) && retryAfter > 0 ? Math.ceil(retryAfter) : 900;
          showLogin('Too many login attempts. Try again in {seconds} seconds.', {seconds});
        }
        else if (response.status === 400) {
          const result = await response.json().catch(() => ({}));
          if (result.error === 'captcha_required') {
            // The ticket is spent whether or not the password was right, so a
            // retry needs a fresh puzzle and the credentials still in place.
            captchaTicket = '';
            keepPassword = true;
            setMessage('login-error', 'Solve the verification puzzle to continue.');
            await captchaLoad();
          } else showLogin('Invalid username or password');
        }
        else showLogin(response.status === 401 ? 'Invalid username or password' : 'Connection error');
      } catch (_) {
        showLogin('Connection error');
      } finally {
        if (!keepPassword) document.getElementById('password').value = '';
        button.disabled = false;
        setMessage('login-submit', 'Login');
      }
    }

    async function logout() {
      try {
        const response = await fetch('/api/admin/logout', {method: 'POST', credentials: 'same-origin'});
        if (response.ok || response.status === 401) showLogin('');
        else setMessage('dashboard-error', 'Failed to log out');
      } catch (_) {
        setMessage('dashboard-error', 'Failed to log out');
      }
    }

    function formatTime(value) {
      if (!value) return '-';
      return new Date(value * 1000).toLocaleString(locale());
    }

    function formatDuration(value) {
      let seconds = Number(value) || 0;
      if (seconds < 0) seconds = 0;
      const days = Math.floor(seconds / 86400);
      seconds %= 86400;
      const hours = Math.floor(seconds / 3600);
      seconds %= 3600;
      const minutes = Math.floor(seconds / 60);
      seconds = Math.floor(seconds % 60);
      if (days > 0) return t('{days}d {hours}h', {days, hours});
      if (hours > 0) return t('{hours}h {minutes}m', {hours, minutes});
      if (minutes > 0) return t('{minutes}m {seconds}s', {minutes, seconds});
      return t('{seconds}s', {seconds});
    }

    function appendEmptyRow(body, colSpan, title = 'No records', hint = '') {
      const row = document.createElement('tr');
      row.dataset.rowKey = 'empty';
      const cell = document.createElement('td');
      cell.className = 'empty';
      cell.colSpan = colSpan;
      appendText(cell, 'span', t(title), 'empty-title');
      if (hint) appendText(cell, 'span', t(hint), 'empty-hint');
      row.appendChild(cell);
      body.appendChild(row);
    }

    function appendText(parent, tag, value, className) {
      const element = document.createElement(tag);
      if (className) element.className = className;
      element.textContent = value;
      parent.appendChild(element);
      return element;
    }

    function labelCell(cell, label) {
      cell.dataset.label = t(label);
      return cell;
    }

    function appendBadge(parent, value, className) {
      return appendText(parent, 'span', value, `badge ${className}`);
    }

    function setDurationDataset(cell, kind, device, base, capturedAt, running, rate) {
      const isRunning = typeof running === 'boolean' ? running : device.online;
      cell.dataset.duration = kind;
      cell.dataset.online = device.online ? '1' : '0';
      cell.dataset.running = isRunning ? '1' : '0';
      cell.dataset.base = String(base || 0);
      cell.dataset.capturedAt = String(capturedAt);
      cell.dataset.rate = String(rate || 1);
    }

    function sessionSummary(device) {
      const targets = Array.isArray(device.active_control_targets) ? device.active_control_targets : [];
      const controlledBy = Array.isArray(device.active_controlled_by) ? device.active_controlled_by : [];
      const controlling = Number(device.active_control_count) || targets.length;
      const controlled = Number(device.active_controlled_count) || controlledBy.length;
      const parts = [];
      if (controlling > 0) {
        const activity = t('controlling {count}', {count: controlling});
        const counts = new Map();
        for (const {route} of device.control_routes || []) {
          const label = routeLabel(route);
          counts.set(label, (counts.get(label) || 0) + 1);
        }
        const routes = [...counts].map(([label, count]) => count > 1 ? `${label} ×${count}` : label);
        parts.push(routes.length ? `${activity} (${routes.join(', ')})` : activity);
      }
      if (controlled > 0) parts.push(t('controlled by {count}', {count: controlled}));
      return parts.join(' · ') || '-';
    }

    function routeLabel(route) {
      return t(route === 'direct' ? 'Direct' : route === 'relay' ? 'Relay' : 'Unreported');
    }

    function peerList(peers, routes) {
      if (routes?.length) return routes.map(({peer_id, route}) =>
        `${peer_id} (${routeLabel(route)})`).join('\n');
      return Array.isArray(peers) && peers.length ? peers.join('\n') : '-';
    }

    function activeDuration(value, activeCount) {
      return Number(activeCount) > 0 ? formatDuration(value) : '-';
    }

    function platformLabel(platform) {
      const normalized = String(platform || '').toLowerCase();
      if (normalized === 'windows') return 'Windows';
      if (normalized === 'macos') return 'macOS';
      if (normalized === 'linux') return 'Linux';
      if (normalized === 'ios') return 'iOS';
      if (normalized === 'android') return 'Android';
      return platform || '';
    }

    function appendDetailItem(parent, label, value, className, dataset) {
      const item = document.createElement('div');
      appendText(item, 'span', t(label));
      const strong = appendText(item, 'strong', value, className);
      if (dataset) {
        Object.keys(dataset).forEach(key => {
          strong.dataset[key] = dataset[key];
        });
      }
      parent.appendChild(item);
      return strong;
    }

    function appendDetailGroup(parent, title) {
      const group = document.createElement('section');
      group.className = 'detail-group';
      appendText(group, 'h3', t(title));
      const fields = document.createElement('div');
      fields.className = 'detail-grid';
      group.appendChild(fields);
      parent.appendChild(group);
      return fields;
    }

    function syncListScroll(kind, body) {
      const {total, ...query} = state[kind];
      const key = JSON.stringify(query);
      if (body.dataset.query !== key) {
        body.closest('.table-wrap').scrollTop = 0;
        body.dataset.query = key;
      }
    }

    // Patch display markup without replacing unchanged text nodes or buttons.
    function patchListNode(current, next) {
      if (current.isEqualNode(next)) return;
      if (current.nodeType !== next.nodeType || current.nodeName !== next.nodeName) {
        current.replaceWith(next);
        return;
      }
      if (current.nodeType === Node.TEXT_NODE) {
        current.nodeValue = next.nodeValue;
        return;
      }
      for (const attribute of Array.from(current.attributes)) {
        if (!next.hasAttribute(attribute.name)) current.removeAttribute(attribute.name);
      }
      for (const attribute of next.attributes) {
        if (current.getAttribute(attribute.name) !== attribute.value) {
          current.setAttribute(attribute.name, attribute.value);
        }
      }
      const currentChildren = Array.from(current.childNodes);
      const nextChildren = Array.from(next.childNodes);
      nextChildren.forEach((child, index) => {
        if (currentChildren[index]) patchListNode(currentChildren[index], child);
        else current.appendChild(child);
      });
      currentChildren.slice(nextChildren.length).forEach(child => child.remove());
    }

    function reconcileListRows(body, fragment) {
      const scroll = body.closest('.table-wrap');
      const {scrollTop, scrollLeft} = scroll;
      const focused = body.contains(document.activeElement) ? document.activeElement : null;
      const currentRows = new Map(Array.from(body.children, row => [row.dataset.rowKey, row]));
      const nextRows = Array.from(fragment.children);
      const nextKeys = new Set(nextRows.map(row => row.dataset.rowKey));
      for (const [key, row] of currentRows) {
        if (!nextKeys.has(key)) row.remove();
      }
      let cursor = body.firstChild;
      for (const next of nextRows) {
        const row = currentRows.get(next.dataset.rowKey) || next;
        if (row !== next) patchListNode(row, next);
        // Leave rows in place unless the server's order or membership changed.
        if (row !== cursor) body.insertBefore(row, cursor);
        cursor = row.nextSibling;
      }
      if (focused && focused.isConnected && document.activeElement !== focused) {
        focused.focus({preventScroll: true});
      }
      if (scroll.scrollTop !== scrollTop) scroll.scrollTop = scrollTop;
      if (scroll.scrollLeft !== scrollLeft) scroll.scrollLeft = scrollLeft;
    }

    function renderDevices(devices, capturedAt = devicesCapturedAt) {
      currentDevices = devices;
      devicesCapturedAt = capturedAt;
      const body = document.getElementById('devices');
      syncListScroll('devices', body);
      const fragment = document.createDocumentFragment();
      if (!devices.length) {
        appendEmptyRow(fragment, 5, 'No matching clients', 'Try another device ID, client category, platform, version or status filter.');
        reconcileListRows(body, fragment);
        return;
      }
      devices.forEach(device => {
        const activeSessions = Number(device.active_session_count) || 0;
        const isExpanded = expandedDevices.has(device.id);
        const row = document.createElement('tr');
        row.dataset.rowKey = `device:${device.id}`;
        row.className = isExpanded ? 'device-row expanded' : 'device-row';
        const clientCell = document.createElement('td');
        labelCell(clientCell, 'Client');
        appendText(clientCell, 'div', device.id, 'device-id');
        const clientMeta = document.createElement('div');
        clientMeta.className = 'client-meta';
        const platform = ['web', 'cli'].includes(device.kind) ? device.kind : device.client_platform;
        const normalizedPlatform = String(platform || '').toLowerCase();
        const platformColor = ['windows', 'macos', 'linux', 'ios', 'android', 'web', 'cli'].includes(normalizedPlatform) ? normalizedPlatform : 'unknown';
        appendBadge(clientMeta, device.kind === 'cli' ? t('CLI client') : device.kind === 'web' ? t('Web client')
          : platformLabel(platform) || t(device.kind === 'mobile' ? 'Mobile client' : 'PC client'), `platform platform-${platformColor}`);
        if (device.client_version) {
          appendBadge(clientMeta, device.client_version, 'version');
        }
        clientCell.appendChild(clientMeta);
        row.appendChild(clientCell);

        const statusCell = document.createElement('td');
        labelCell(statusCell, 'State');
        appendBadge(statusCell, t(device.online ? 'Online' : 'Offline'),
          device.online ? 'online' : 'offline');
        if (activeSessions > 0) {
          appendText(statusCell, 'span', sessionSummary(device), 'session-summary');
        }
        row.appendChild(statusCell);

        const currentCell = appendText(row, 'td', device.online ? formatDuration(device.online_duration_seconds) : '-');
        labelCell(currentCell, 'Current online');
        setDurationDataset(currentCell, 'current', device, device.online_duration_seconds, capturedAt);
        const lastSeenCell = labelCell(document.createElement('td'), 'Last seen');
        if (device.updated_at) {
          const date = new Date(device.updated_at * 1000);
          const time = appendText(lastSeenCell, 'time', date.toLocaleTimeString(locale(),
            {hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false}));
          time.dateTime = date.toISOString();
          time.title = formatTime(device.updated_at);
          appendText(lastSeenCell, 'span', date.toLocaleDateString(locale()), 'subline');
        } else lastSeenCell.textContent = '-';
        row.appendChild(lastSeenCell);
        const detailCell = document.createElement('td');
        detailCell.className = 'detail-action';
        labelCell(detailCell, 'Detail');
        const detailButton = document.createElement('button');
        detailButton.type = 'button';
        detailButton.dataset.deviceId = device.id;
        detailButton.setAttribute('aria-expanded', String(isExpanded));
        detailButton.setAttribute('aria-label', `${t(isExpanded ? 'Hide' : 'Details')} · ${device.id}`);
        detailButton.textContent = t(isExpanded ? 'Hide' : 'Details');
        detailButton.addEventListener('click', event => {
          const opening = !expandedDevices.has(device.id);
          if (opening) expandedDevices.add(device.id);
          else expandedDevices.delete(device.id);
          renderDevices(currentDevices);
          if (opening) {
            const detailsRow = event.currentTarget.closest('tr').nextElementSibling;
            detailsRow.scrollIntoView({block: 'nearest', inline: 'nearest'});
          }
        });
        detailCell.appendChild(detailButton);
        row.appendChild(detailCell);
        fragment.appendChild(row);

        if (isExpanded) {
          const detailsRow = document.createElement('tr');
          detailsRow.dataset.rowKey = `details:${device.id}`;
          detailsRow.className = 'details-row';
          const detailsCell = document.createElement('td');
          detailsCell.colSpan = 5;
          const details = document.createElement('div');
          details.className = 'device-details';
          const connection = appendDetailGroup(details, 'Connection');
          const currentOnline = appendDetailItem(
            connection, 'Current online',
            device.online ? formatDuration(device.online_duration_seconds) : '-');
          setDurationDataset(currentOnline, 'current-online', device,
            device.online_duration_seconds, capturedAt);
          appendDetailItem(connection, 'Online since', formatTime(device.online_since));
          appendDetailItem(connection, 'Last offline time', formatTime(device.online ? 0 : device.updated_at));
          const activeControlCount = Number(device.active_control_count) || 0;
          const activeControlledCount = Number(device.active_controlled_count) || 0;
          const controlling = appendDetailGroup(details, 'Control activity');
          const currentControl = appendDetailItem(
            controlling, 'Current control',
            activeDuration(device.current_control_seconds, activeControlCount));
          setDurationDataset(currentControl, 'current-control', device,
            device.current_control_seconds, capturedAt,
            activeControlCount > 0, activeControlCount);
          appendDetailItem(controlling, 'Controlling', peerList(device.active_control_targets, device.control_routes), 'peer-list');
          const controlled = appendDetailGroup(details, 'Controlled activity');
          const currentControlled = appendDetailItem(
            controlled, 'Current controlled',
            activeDuration(device.current_controlled_seconds, activeControlledCount));
          setDurationDataset(currentControlled, 'current-controlled', device,
            device.current_controlled_seconds, capturedAt,
            activeControlledCount > 0, activeControlledCount);
          appendDetailItem(controlled, 'Controlled by', peerList(device.active_controlled_by, device.controlled_by_routes), 'peer-list');
          detailsCell.appendChild(details);
          detailsRow.appendChild(detailsCell);
          fragment.appendChild(detailsRow);
        }
      });
      updateLiveDurations(fragment);
      reconcileListRows(body, fragment);
    }

    function renderSessions(sessions) {
      currentSessions = sessions;
      const body = document.getElementById('sessions');
      syncListScroll('sessions', body);
      const fragment = document.createDocumentFragment();
      if (!sessions.length) {
        appendEmptyRow(fragment, 3, state.sessions.search ? 'No matching sessions' : 'No active sessions',
          state.sessions.search ? 'Try another session or user ID.' : 'Remote sessions will appear here when a connection starts.');
        reconcileListRows(body, fragment);
        return;
      }
      sessions.forEach(session => {
        const row = document.createElement('tr');
        row.dataset.rowKey = `session:${session.transmission_id}`;
        row.className = 'session-row';
        const transmissionCell = document.createElement('td');
        labelCell(transmissionCell, 'Host');
        appendText(transmissionCell, 'div', session.host_id, 'device-id');
        if (session.transmission_id !== session.host_id) {
          appendText(transmissionCell, 'span', t('Session {id}', {id: session.transmission_id}), 'subline session-id');
        }
        if (session.recovering_count) appendText(transmissionCell, 'span',
          t('Recovering: {count}', {count: session.recovering_count}), 'subline');
        row.appendChild(transmissionCell);

        const participantsCell = document.createElement('td');
        labelCell(participantsCell, 'Controllers');
        if (session.guest_ids.length > 1) {
          appendText(participantsCell, 'span', t('{count} controllers', {count: session.guest_ids.length}), 'participant-count');
        }
        const guests = document.createElement('div');
        guests.className = 'session-guests';
        for (const guest of session.guest_ids)
          appendText(guests, 'span', `${guest} · ${routeLabel(session.guest_routes?.[guest])}`);
        if (!session.guest_ids.length) guests.textContent = '-';
        participantsCell.appendChild(guests);
        row.appendChild(participantsCell);

        const actionCell = document.createElement('td');
        labelCell(actionCell, 'Action');
        const button = document.createElement('button');
        button.className = 'danger';
        button.type = 'button';
        button.setAttribute('aria-label', `${t('Disconnect')} · ${session.transmission_id}`);
        button.textContent = t('Disconnect');
        button.dataset.id = session.transmission_id;
        button.dataset.host = session.host_id;
        button.disabled = disconnectingSessions.has(session.transmission_id) || session.recovering_count > 0;
        button.addEventListener('click', () => disconnectSession(button.dataset.id, button.dataset.host, button));
        actionCell.appendChild(button);
        row.appendChild(actionCell);
        fragment.appendChild(row);
      });
      reconcileListRows(body, fragment);
    }

    function buildOverviewUrl() {
      const params = new URLSearchParams();
      params.set('device_limit', state.devices.limit);
      params.set('device_offset', state.devices.offset);
      params.set('device_filter', state.devices.filter);
      params.set('device_kind', state.devices.kind);
      if (state.devices.platform) params.set('device_platform', state.devices.platform);
      if (state.devices.version) params.set('device_version', state.devices.version);
      params.set('device_sort', state.devices.sort);
      params.set('device_order', state.devices.order);
      params.set('session_limit', state.sessions.limit);
      params.set('session_offset', state.sessions.offset);
      if (state.devices.search) params.set('device_search', state.devices.search);
      if (state.sessions.search) params.set('session_search', state.sessions.search);
      return `/api/admin/overview?${params.toString()}`;
    }

    function syncPage(pageState, pageData) {
      if (!pageData) return false;
      pageState.limit = pageData.limit;
      pageState.offset = pageData.offset;
      pageState.total = pageData.total;
      if (pageState.total > 0 && pageState.offset >= pageState.total && pageState.limit > 0) {
        pageState.offset = Math.floor((pageState.total - 1) / pageState.limit) * pageState.limit;
        return true;
      }
      return false;
    }

    function updatePager(kind) {
      const page = state[kind];
      const prefix = kind === 'devices' ? 'device' : 'session';
      const start = page.total === 0 ? 0 : Math.min(page.offset + 1, page.total);
      const end = Math.min(page.offset + page.limit, page.total);
      document.getElementById(`${prefix}-page-info`).textContent = t('{start}-{end} of {total}', {start, end, total: page.total});
      document.getElementById(`${prefix}-prev`).disabled = page.offset === 0;
      document.getElementById(`${prefix}-next`).disabled = page.offset + page.limit >= page.total;
      document.getElementById(`${prefix}-limit`).value = String(page.limit);
      if (kind === 'devices') {
        document.getElementById('device-kind').value = page.kind;
        document.getElementById('device-sort').value = page.sort;
        document.getElementById('device-order').textContent = t(page.order === 'asc' ? 'ASC' : 'DESC');
        document.getElementById('device-order').title = t(page.order === 'asc' ? 'Ascending' : 'Descending');
        updateFilterSummary();
      }
    }

    function applyDeviceCounts(counts) {
      if (counts) {
        ['all', 'online', 'offline', 'active'].forEach(filter => {
          const count = Number(counts[filter]) || 0;
          const countElement = document.getElementById(`device-count-${filter}`);
          if (countElement) countElement.textContent = count;
        });
      }
      document.querySelectorAll('[data-device-filter]').forEach(button => {
        button.classList.toggle('active', button.dataset.deviceFilter === state.devices.filter);
        button.setAttribute('aria-pressed', button.dataset.deviceFilter === state.devices.filter ? 'true' : 'false');
      });
    }

    function applyDeviceKindCounts(counts) {
      const kindSelect = document.getElementById('device-kind');
      if (!kindSelect) return;
      if (counts) deviceKindCounts = counts;
      counts = deviceKindCounts;
      const labels = {pc: t('PC'), mobile: t('Mobile'), web: t('Web'), cli: t('CLI')};
      Array.from(kindSelect.options).forEach(option => {
        const value = option.value;
        const count = counts && Object.prototype.hasOwnProperty.call(counts, value)
          ? Number(counts[value]) || 0
          : null;
        option.textContent = count === null ? labels[value] : `${labels[value]} ${count}`;
      });
      kindSelect.value = state.devices.kind;
    }

    function applyDeviceClientFilters(options) {
      if (options) deviceClientFilters = options;
      for (const [field, values, label] of [
        ['platform', deviceClientFilters.platforms, 'All platforms'],
        ['version', deviceClientFilters.versions, 'All versions']
      ]) {
        const select = document.getElementById(`device-${field}`);
        const selected = state.devices[field];
        const choices = Array.from(new Set([...(values || []), selected].filter(Boolean)));
        choices.sort((a, b) => field === 'version'
          ? b.localeCompare(a, 'en', {numeric: true}) : a.localeCompare(b, 'en'));
        const fragment = document.createDocumentFragment();
        const all = appendText(fragment, 'option', t(label));
        all.value = '';
        for (const value of choices) {
          const option = appendText(fragment, 'option', field === 'platform' ? platformLabel(value) : value);
          option.value = value;
        }
        // Keep native selects intact during polling, including when open.
        const next = select.cloneNode(false);
        next.appendChild(fragment);
        patchListNode(select, next);
        if (select.value !== selected) select.value = selected;
      }
      updateFilterSummary();
    }

    function updateFilterSummary() {
      const count = Number(Boolean(state.devices.platform)) + Number(Boolean(state.devices.version))
        + Number(state.devices.sort !== 'status' || state.devices.order !== 'desc');
      setMessage('device-filter-toggle', count ? 'Filters ({count})' : 'Filters', {count});
      document.getElementById('device-filter-toggle').classList.toggle('has-filters', count > 0);
    }

    function setMetric(id, value) {
      const element = document.getElementById(id);
      const text = String(value ?? '—');
      element.textContent = text;
      element.style.setProperty('--metric-digits', Math.max(3, text.length));
      element.title = text;
    }

    function applyStats(stats) {
      if (stats.server_version) {
        document.getElementById('server-version').textContent = stats.server_version;
        document.getElementById('about-server-version').textContent = stats.server_version;
      }
      setMetric('metric-devices', stats.online_pc_client_count ?? stats.online_device_count);
      setMetric('metric-mobile', stats.online_mobile_client_count ?? 0);
      setMetric('metric-web', stats.online_web_client_count);
      setMetric('metric-cli', stats.online_cli_client_count ?? 0);
      setMetric('metric-sessions', stats.active_connection_count);
      const daily = stats.daily_active_controllers;
      for (const kind of ['pc', 'mobile', 'web', 'cli']) {
        for (const period of ['today', 'yesterday']) {
          setMetric(`metric-${kind}-${period}`, daily?.[period]?.[kind]);
        }
      }
      const coverage = document.getElementById('daily-coverage');
      coverage.classList.toggle('hidden', !daily?.today?.partial && !daily?.yesterday?.partial);
      if (daily?.today?.partial) {
        const time = new Intl.DateTimeFormat('en-GB', {
          timeZone: 'Asia/Shanghai', hour: '2-digit', minute: '2-digit', hourCycle: 'h23'
        }).format(new Date(daily.started_at * 1000));
        setMessage('daily-coverage', 'Collection started at {time} today · partial data', {time});
      } else if (daily?.yesterday?.partial) {
        setMessage('daily-coverage', 'Yesterday contains partial data from the first collection day.');
      }
      const recovery = document.getElementById('recovery-count');
      setMessage('recovery-count', 'Recovering: {count}', {count: stats.recovering_connection_count || 0});
      recovery.classList.toggle('hidden', !stats.recovering_connection_count);
      lastRefreshAt = Date.now();
      updateRefreshTime();
    }

    function updateLiveDurations(root = document) {
      if (root === document && document.hidden) return;
      const now = Math.floor(Date.now() / 1000);
      root.querySelectorAll('[data-duration]').forEach(cell => {
        if (cell.dataset.running !== '1') return;
        const base = Number(cell.dataset.base) || 0;
        const capturedAt = Number(cell.dataset.capturedAt) || now;
        const rate = Number(cell.dataset.rate) || 1;
        const value = formatDuration(base + rate * (now - capturedAt));
        if (cell.textContent !== value) cell.textContent = value;
      });
    }

    async function refreshStats() {
      let response;
      try {
        response = await fetch('/api/admin/stats', {credentials: 'same-origin', signal: AbortSignal.timeout(12000)});
      } catch (_) {
        setMessage('refresh-error', 'Connection error');
        return false;
      }
      if (response.status === 401) {
        showLogin('');
        return false;
      }
      if (!response.ok) {
        setMessage('refresh-error', 'Connection error');
        return false;
      }
      const data = await response.json();
      setMessage('refresh-error', '');
      applyStats(data.stats);
      return true;
    }

    async function refreshLists() {
      if (currentPage !== 'overview' || document.hidden || dashboardView.classList.contains('hidden')) return;
      if (listRefreshInFlight) {
        listRefreshPending = true;
        return;
      }
      listRefreshInFlight = true;
      const serial = ++listRefreshSerial;
      const refreshButton = document.getElementById('list-refresh');
      refreshButton.disabled = true;
      refreshButton.setAttribute('aria-busy', 'true');
      try {
        await loadLists(serial);
      } catch (_) {
        if (serial === listRefreshSerial && !dashboardView.classList.contains('hidden')) {
          setMessage('refresh-error', 'Connection error');
        }
      } finally {
        listRefreshInFlight = false;
        refreshButton.disabled = false;
        refreshButton.setAttribute('aria-busy', 'false');
        if (listRefreshPending && !dashboardView.classList.contains('hidden')) {
          listRefreshPending = false;
          void refreshLists();
        }
      }
    }

    async function loadLists(serial) {
      const requestedUrl = buildOverviewUrl();
      const response = await fetch(requestedUrl, {
        credentials: 'same-origin',
        signal: AbortSignal.timeout(12000)
      });
      if (serial !== listRefreshSerial || dashboardView.classList.contains('hidden')) {
        return;
      }
      if (response.status === 401) {
        showLogin('');
        return;
      }
      if (!response.ok) {
        throw new Error('Failed to refresh lists');
      }
      const data = await response.json();
      if (serial !== listRefreshSerial || requestedUrl !== buildOverviewUrl() || dashboardView.classList.contains('hidden')) {
        return;
      }
      setMessage('refresh-error', '');
      applyStats(data.stats);
      if (data.devices_page && data.devices_page.kind) {
        state.devices.kind = data.devices_page.kind;
      }
      const reloadDevices = syncPage(state.devices, data.devices_page);
      const reloadSessions = syncPage(state.sessions, data.sessions_page);
      if (reloadDevices || reloadSessions) {
        listRefreshPending = true;
        return;
      }
      applyDeviceCounts(data.device_counts);
      applyDeviceKindCounts(data.device_kind_counts);
      applyDeviceClientFilters(data.device_client_filters);
      renderDevices(data.devices || [], Math.floor(Date.now() / 1000));
      renderSessions(data.sessions || []);
      updatePager('devices');
      updatePager('sessions');
    }

    async function disconnectSession(id, host, button) {
      if (disconnectingSessions.has(id)) return;
      if (!confirm(t('Disconnect session {id} for host {host}? Devices stay online.', {id, host}))) return;
      disconnectingSessions.add(id);
      button.disabled = true;
      try {
        const response = await fetch(`/api/admin/sessions/${encodeURIComponent(id)}/disconnect`, {
          method: 'POST',
          credentials: 'same-origin'
        });
        if (response.ok) refreshLists();
        else setMessage('refresh-error', 'Failed to disconnect session');
      } catch (_) {
        setMessage('refresh-error', 'Failed to disconnect session');
      } finally {
        disconnectingSessions.delete(id);
        button.disabled = false;
        document.querySelectorAll('#sessions button[data-id]').forEach(current => {
          if (current.dataset.id === id) current.disabled = false;
        });
      }
    }

    // Native selects can retain :focus-visible after pointer interaction.
    // Track the input method without blurring controls or interrupting typing.
    document.addEventListener('pointerdown', () => {
      document.documentElement.dataset.focusInput = 'pointer';
    }, {capture: true, passive: true});
    document.addEventListener('keydown', event => {
      if (!event.altKey && !event.ctrlKey && !event.metaKey) {
        document.documentElement.dataset.focusInput = 'keyboard';
      }
    }, {capture: true});

    document.getElementById('language').addEventListener('change', event => setLanguage(event.target.value));
    document.getElementById('login-form').addEventListener('submit', login);
    document.getElementById('logout').addEventListener('click', logout);
    document.getElementById('device-filter-toggle').addEventListener('click', (event) => {
      const expanded = event.currentTarget.getAttribute('aria-expanded') !== 'true';
      event.currentTarget.setAttribute('aria-expanded', String(expanded));
      document.getElementById('client-filters').classList.toggle('is-expanded', expanded);
    });
    const metricsHelp = document.querySelector('.metrics-help');
    document.addEventListener('click', event => {
      if (!metricsHelp.contains(event.target)) metricsHelp.open = false;
    });
    document.addEventListener('keydown', event => {
      if (event.key === 'Escape' && metricsHelp.open) {
        metricsHelp.open = false;
        metricsHelp.querySelector('summary').focus();
      }
    });
    document.getElementById('device-search').addEventListener('input', (event) => {
      state.devices.search = event.target.value.trim();
      state.devices.offset = 0;
      clearTimeout(searchTimers.devices);
      searchTimers.devices = setTimeout(refreshLists, 250);
    });
    // Chrome ignores autocomplete="off" and, once the login form has been
    // submitted in the same document, leaks the saved admin username into the
    // search boxes — silently filtering the device list by it. The boxes start
    // readonly (autofill cannot enter them); focusing makes one editable, and
    // a value that appeared without trusted user typing is cleared once so the
    // list is not filtered by the leaked username.
    for (const searchId of ['device-search', 'session-search', 'risk-search']) {
      const searchInput = document.getElementById(searchId);
      if (!searchInput) continue;
      searchInput.addEventListener('focus', () => {
        searchInput.readOnly = false;
        if (searchInput.value && !searchInput.dataset.userTyped) {
          searchInput.value = '';
          searchInput.dispatchEvent(new Event('input', { bubbles: true }));
        }
      });
      searchInput.addEventListener('input', (event) => {
        if (event.isTrusted) searchInput.dataset.userTyped = '1';
      });
      searchInput.addEventListener('blur', () => {
        if (!searchInput.value) searchInput.readOnly = true;
      });
    }
    document.querySelectorAll('[data-device-filter]').forEach(button => {
      button.addEventListener('click', () => {
        state.devices.filter = button.dataset.deviceFilter;
        state.devices.offset = 0;
        expandedDevices.clear();
        applyDeviceCounts();
        refreshLists();
      });
    });
    document.getElementById('device-kind').addEventListener('change', (event) => {
      state.devices.kind = ['pc', 'mobile', 'web', 'cli'].includes(event.target.value) ? event.target.value : 'pc';
      state.devices.platform = '';
      state.devices.version = '';
      state.devices.offset = 0;
      expandedDevices.clear();
      applyDeviceKindCounts();
      applyDeviceClientFilters({platforms: [], versions: []});
      refreshLists();
    });
    for (const field of ['platform', 'version']) {
      document.getElementById(`device-${field}`).addEventListener('change', event => {
        state.devices[field] = event.target.value;
        state.devices.offset = 0;
        expandedDevices.clear();
        refreshLists();
      });
    }
    document.getElementById('device-sort').addEventListener('change', (event) => {
      state.devices.sort = event.target.value;
      state.devices.offset = 0;
      refreshLists();
    });
    document.getElementById('device-order').addEventListener('click', () => {
      state.devices.order = state.devices.order === 'asc' ? 'desc' : 'asc';
      state.devices.offset = 0;
      refreshLists();
    });
    document.getElementById('session-search').addEventListener('input', (event) => {
      state.sessions.search = event.target.value.trim();
      state.sessions.offset = 0;
      clearTimeout(searchTimers.sessions);
      searchTimers.sessions = setTimeout(refreshLists, 250);
    });
    document.getElementById('device-limit').addEventListener('change', (event) => {
      state.devices.limit = Number(event.target.value);
      state.devices.offset = 0;
      refreshLists();
    });
    document.getElementById('session-limit').addEventListener('change', (event) => {
      state.sessions.limit = Number(event.target.value);
      state.sessions.offset = 0;
      refreshLists();
    });
    document.getElementById('device-prev').addEventListener('click', () => {
      state.devices.offset = Math.max(0, state.devices.offset - state.devices.limit);
      refreshLists();
    });
    document.getElementById('device-next').addEventListener('click', () => {
      if (state.devices.offset + state.devices.limit < state.devices.total) {
        state.devices.offset += state.devices.limit;
        refreshLists();
      }
    });
    document.getElementById('session-prev').addEventListener('click', () => {
      state.sessions.offset = Math.max(0, state.sessions.offset - state.sessions.limit);
      refreshLists();
    });
    document.getElementById('session-next').addEventListener('click', () => {
      if (state.sessions.offset + state.sessions.limit < state.sessions.total) {
        state.sessions.offset += state.sessions.limit;
        refreshLists();
      }
    });
    document.getElementById('list-refresh').addEventListener('click', refreshLists);
    document.addEventListener('visibilitychange', () => {
      if (!document.hidden && !dashboardView.classList.contains('hidden')) {
        refreshLists();
      }
    });
    Object.assign(chinese, {
      'Device data requests': '设备数据请求',
      "Query one device and its controller identity. Export a database summary or clean offline records after verifying the requester's authority.": '查询单台设备及其控制端身份；核验申请权限后，可导出数据库摘要或清理离线记录。',
      'Request reference': '请求编号',
      'Query data': '查询数据',
      'Use an opaque case reference, not a name, email, password or verification evidence. For C- identities, enter the original device ID.': '请求编号仅用字母、数字、连字符或下划线，不要填写姓名、邮箱、密码或核验材料。C- 开头的控制端身份请填写原设备 ID。',
      "Exports exclude passwords, hashes, other devices' identifiers, legacy location fields, runtime subscriptions, logs and backups. Cleanups remove related database rows and current in-memory subscriptions; logs, backups and client-local data need separate handling.": '导出不包含密码及摘要、其他设备标识、旧地域字段、运行时订阅、日志或备份。清理会移除关联的数据库记录及当前内存订阅；日志、备份和客户端本地数据需另行处理。',
      'Admin password': '管理员密码',
      "I have verified the requester's authority and the requested scope.": '我已核验申请人的权限，并确认了请求范围。',
      'Export summary (JSON)': '导出摘要（JSON）',
      'Cleanup scope': '清理范围',
      'History only — keep device identity': '仅历史数据，保留设备身份',
      'History and device identity': '历史数据及设备身份',
      'Type the device ID again to confirm': '再次输入设备 ID 以确认',
      'Clean selected data': '清理所选数据',
      'Credential records': '设备身份记录数',
      'Daily activity records': '日活记录数',
      'Association records': '历史关联记录数',
      'Session records': '活动／恢复中会话记录数',
      'Cleanup available': '是否可清理',
      'Yes': '是',
      'No — device or session is active': '否，设备或会话仍在使用',
      'Removes offline state, version/platform, historical associations and daily activity records. The device ID and admission password remain valid.': '清理离线状态、版本／平台、历史关联和日活记录；设备 ID 与准入密码保持有效。',
      'Also removes the registered device ID and password digest. This cannot be undone; reconnecting may register a new device ID.': '同时删除设备登记及密码摘要。此操作不可撤销；再次连接可能登记为新的设备 ID。',
      'Enter the admin password and confirm that you have verified the request.': '请输入管理员密码，并勾选已核验请求权限。',
      'The confirmation device ID does not match.': '确认设备 ID 与当前查询目标不一致。',
      'Clean {id} with scope: {scope}? Logs, backups and local client data will remain.': '确定对设备 {id} 执行“{scope}”？日志、备份和客户端本地数据仍会保留。',
      'Cleanup completed. Audit #{audit}. Removed: {presence} state records, {associations} associations, {credentials} credentials. Logs and backups were not deleted.': '清理完成，审计编号 {audit}。删除 {presence} 条状态、{associations} 条关联、{credentials} 条身份记录；未删除日志和备份。',
      'Export downloaded. Handle the file securely before sharing it with the verified requester.': '摘要已下载。请妥善保管，并确认接收人权限后再提供文件。',
      'Device data not found.': '未找到设备数据。',
      'The device is online or has an active/recoverable session. Disconnect the device and retry after the session ends.': '设备仍在线或存在活动／恢复中会话。请先让设备离线并等待会话结束，再重新查询。',
      'Data changed after the preview. Query again before cleaning.': '预览后数据已发生变化，请重新查询后再清理。',
      'Admin password verification failed. After five failures, wait one minute before retrying.': '管理员密码验证失败。连续失败五次后需等待一分钟再试。',
      'The security token is invalid. Sign in again.': '安全令牌失效，请重新登录。',
      'Too many related records for this tool. Arrange supervised offline processing.': '关联记录过多，超出此工具处理范围，请安排受控的离线处理。',
      'Invalid device ID or request reference.': '设备 ID 或请求编号格式无效。',
      'The operation failed. Query again to verify the current state before retrying.': '操作失败，请重新查询当前状态后再试。',
      'Slide verification': '滑动验证',
      'New puzzle': '换一张',
      'Puzzle piece': '拼图滑块',
      'Drag the piece into the gap.': '拖动拼图块到缺口处。',
      'Checking…': '正在校验…',
      'Verified.': '校验通过。',
      'Verification service unavailable.': '验证服务暂不可用。',
      'The piece did not line up. Try again.': '拼图位置不正确，请重试。',
      'Solve the verification puzzle to continue.': '请先完成滑动验证。'
    });

    let dataPreview = null;
    let dataCsrf = '';
    let dataSerial = 0;
    let dataBusy = false;
    const dataElement = id => document.getElementById(`data-${id}`);

    function resetDeviceData(clearSession = true) {
      ++dataSerial;
      dataPreview = null;
      if (clearSession) {
        dataCsrf = '';
        dataElement('device-id').value = '';
        dataElement('request-ref').value = '';
      }
      dataElement('scope').value = 'history';
      dataElement('result').classList.add('hidden');
      dataElement('summary').replaceChildren();
      dataElement('presence').replaceChildren();
      dataElement('admin-password').value = '';
      dataElement('confirm-id').value = '';
      dataElement('verified').checked = false;
      setMessage('data-error', '');
      setMessage('data-status', '');
      updateDataButtons();
    }

    function updateDataButtons() {
      for (const id of ['device-id', 'request-ref', 'admin-password', 'verified', 'scope', 'confirm-id']) {
        dataElement(id).disabled = dataBusy;
      }
      dataElement('query').disabled = dataBusy;
      dataElement('export').disabled = dataBusy || !dataPreview;
      dataElement('cleanup').disabled = dataBusy || !dataPreview || !dataPreview.cleanup_allowed;
    }

    function renderDataPreview() {
      const scope = dataElement('scope').value;
      setMessage('data-cleanup-help', scope === 'identity'
        ? 'Also removes the registered device ID and password digest. This cannot be undone; reconnecting may register a new device ID.'
        : 'Removes offline state, version/platform, historical associations and daily activity records. The device ID and admission password remain valid.');
      if (!dataPreview) return;
      const summary = dataElement('summary');
      summary.replaceChildren();
      for (const [label, value] of [
        ['Device ID', dataPreview.device_id],
        ['Credential records', dataPreview.credential_records],
        ['Association records', dataPreview.association_records],
        ['Session records', dataPreview.active_session_records],
        ['Daily activity records', dataPreview.daily_controller_activity?.length ?? 0],
        ['Cleanup available', t(dataPreview.cleanup_allowed ? 'Yes' : 'No — device or session is active')]
      ]) appendDetailItem(summary, label, String(value));
      const rows = dataElement('presence');
      rows.replaceChildren();
      for (const record of dataPreview.presence) {
        const row = document.createElement('tr');
        row.className = 'data-presence-row';
        const values = [record.device_id, t(record.online ? 'Online' : 'Offline'),
          formatTime(record.updated_at), `${record.client_platform || '-'} / ${record.client_version || '-'}`];
        const labels = ['Device ID', 'State', 'Last seen', 'Client'];
        values.forEach((value, index) => labelCell(appendText(row, 'td', value), labels[index]));
        rows.appendChild(row);
      }
      if (!dataPreview.presence.length) appendEmptyRow(rows, 4);
      dataElement('result').classList.remove('hidden');
      updateDataButtons();
    }

    function dataErrorMessage(code) {
      return ({
        device_not_found: 'Device data not found.',
        device_busy: 'The device is online or has an active/recoverable session. Disconnect the device and retry after the session ends.',
        stale_preview: 'Data changed after the preview. Query again before cleaning.',
        reauthentication_failed: 'Admin password verification failed. After five failures, wait one minute before retrying.',
        invalid_csrf: 'The security token is invalid. Sign in again.',
        device_data_too_large: 'Too many related records for this tool. Arrange supervised offline processing.',
        invalid_request: 'Invalid device ID or request reference.',
        verification_required: 'Enter the admin password and confirm that you have verified the request.',
        confirmation_mismatch: 'The confirmation device ID does not match.'
      })[code] || 'The operation failed. Query again to verify the current state before retrying.';
    }

    async function requestDeviceData(action, body, serial) {
      if (!dataCsrf) {
        const session = await fetch('/api/admin/data-session', {credentials: 'same-origin', cache: 'no-store'});
        if (serial !== dataSerial) return null;
        if (session.status === 401) { showLogin(''); return null; }
        if (!session.ok) throw new Error('data_operation_failed');
        dataCsrf = (await session.json()).csrf_token;
      }
      if (serial !== dataSerial) return null;
      const response = await fetch(`/api/admin/device-data/${action}`, {
        method: 'POST', credentials: 'same-origin', cache: 'no-store',
        headers: {'Content-Type': 'application/json', 'X-CrossDesk-CSRF': dataCsrf},
        body: JSON.stringify(body)
      });
      if (serial !== dataSerial) return null;
      if (response.status === 401) { showLogin(''); return null; }
      const result = await response.json();
      if (!response.ok) throw new Error(result.error || 'data_operation_failed');
      return result;
    }

    async function queryDeviceData(event) {
      event.preventDefault();
      if (dataBusy) return;
      resetDeviceData(false);
      const serial = dataSerial;
      dataBusy = true;
      updateDataButtons();
      try {
        const result = await requestDeviceData('query', {
          device_id: dataElement('device-id').value.trim(),
          request_ref: dataElement('request-ref').value.trim()
        }, serial);
        if (!result || serial !== dataSerial) return;
        dataPreview = result.data;
        renderDataPreview();
      } catch (error) {
        if (serial === dataSerial) setMessage('data-error', dataErrorMessage(error.message));
      } finally { dataBusy = false; updateDataButtons(); }
    }

    async function runDeviceDataAction(action) {
      if (dataBusy || !dataPreview) return;
      setMessage('data-error', '');
      setMessage('data-status', '');
      const body = {
        device_id: dataPreview.device_id,
        request_ref: dataElement('request-ref').value.trim(),
        admin_password: dataElement('admin-password').value,
        authorization_verified: dataElement('verified').checked,
        revision: dataPreview.revision,
        scope: dataElement('scope').value,
        confirm_device_id: dataElement('confirm-id').value.trim()
      };
      if (!body.admin_password || !body.authorization_verified) {
        setMessage('data-error', 'Enter the admin password and confirm that you have verified the request.');
        return;
      }
      if (action === 'cleanup') {
        if (body.confirm_device_id !== body.device_id) {
          setMessage('data-error', 'The confirmation device ID does not match.'); return;
        }
        if (!confirm(t('Clean {id} with scope: {scope}? Logs, backups and local client data will remain.', {
          id: body.device_id, scope: t(body.scope === 'identity' ? 'History and device identity' : 'History only — keep device identity')
        }))) return;
      }
      const serial = dataSerial;
      dataElement('admin-password').value = '';
      dataBusy = true;
      updateDataButtons();
      try {
        const result = await requestDeviceData(action, body, serial);
        if (!result || serial !== dataSerial) return;
        if (action === 'export') {
          const url = URL.createObjectURL(new Blob([JSON.stringify(result, null, 2)], {type: 'application/json'}));
          const link = document.createElement('a');
          link.href = url; link.download = `crossdesk-device-${body.device_id}.json`;
          document.body.appendChild(link); link.click(); link.remove();
          setTimeout(() => URL.revokeObjectURL(url), 1000);
          setMessage('data-status', 'Export downloaded. Handle the file securely before sharing it with the verified requester.');
        } else {
          resetDeviceData(false);
          dataElement('status').removeAttribute('data-i18n');
          dataElement('status').textContent = t('Cleanup completed. Audit #{audit}. Removed: {presence} state records, {associations} associations, {credentials} credentials. Logs and backups were not deleted.', {
            audit: result.audit_id, ...result.removed
          });
          refreshLists();
        }
      } catch (error) {
        if (serial === dataSerial) {
          if (action === 'cleanup' && ['stale_preview', 'device_busy', 'data_operation_failed'].includes(error.message)) resetDeviceData(false);
          setMessage('data-error', dataErrorMessage(error.message));
        }
      } finally { body.admin_password = ''; dataBusy = false; updateDataButtons(); }
    }

    const announcementElement = id => document.getElementById(`announcement-${id}`);
    let announcementItems = [], announcementOffset = 0, announcementTotal = 0;
    let announcementEditing = {id: 0, revision: 0, published: false};
    let announcementBusy = false, announcementLoadSerial = 0;

    function renderAnnouncements() {
      const list = announcementElement('list');
      list.replaceChildren();
      if (!announcementItems.length) {
        const empty = document.createElement('p');
        empty.textContent = t('No announcements'); list.append(empty);
      }
      for (const item of announcementItems) {
        const button = document.createElement('button');
        button.type = 'button'; button.className = 'announcement-item';
        button.disabled = announcementBusy;
        button.setAttribute('aria-pressed', String(item.id === announcementEditing.id));
        const title = document.createElement('strong'); title.textContent = item.title;
        const meta = document.createElement('small');
        meta.textContent = `${t(item.published ? 'Published' : 'Draft')} · ${new Date(item.updated_at * 1000).toLocaleString(locale())}`;
        button.append(title, meta);
        button.addEventListener('click', () => editAnnouncement(item)); list.append(button);
      }
      announcementElement('prev').disabled = announcementBusy || announcementOffset === 0;
      announcementElement('next').disabled = announcementBusy || announcementOffset + 20 >= announcementTotal;
      announcementElement('refresh').disabled = announcementBusy;
      announcementElement('delete').classList.toggle('hidden', !announcementEditing.id || announcementEditing.published);
      announcementElement('page').textContent = `${announcementTotal ? announcementOffset + 1 : 0}–${Math.min(announcementOffset + 20, announcementTotal)} / ${announcementTotal}`;
      setMessage('announcement-editor-heading', announcementEditing.id ? 'Edit announcement' : 'New announcement');
      setMessage('announcement-draft', announcementEditing.published ? 'Withdraw and save draft' : 'Save draft');
    }

    function editAnnouncement(item = {id: 0, revision: 0, published: false, title: '', body: ''}) {
      announcementEditing = {id: item.id, revision: item.revision, published: item.published};
      announcementElement('title').value = item.title;
      announcementElement('body').value = item.body;
      setMessage('announcement-status', ''); setMessage('announcement-error', '');
      renderAnnouncements();
    }

    function announcementError(error) {
      setMessage('announcement-error', error.message === 'stale_announcement'
        ? 'Announcement changed or was deleted elsewhere. Refresh and select it again.'
        : error.message === 'invalid_announcement_text' ? 'Announcement text is empty or exceeds the byte limit.'
        : 'Unable to load, save or delete announcements. Please retry.');
    }

    async function announcementRequest(options) {
      const response = await fetch(`/api/admin/announcements${options ? '' : `?offset=${announcementOffset}`}`, {
        credentials: 'same-origin', cache: 'no-store', signal: AbortSignal.timeout(12000), ...options
      });
      if (response.status === 401) { showLogin(''); throw new Error('unauthorized'); }
      const result = await response.json();
      if (!response.ok) throw new Error(result.error);
      return result;
    }

    async function loadAnnouncements() {
      const serial = ++announcementLoadSerial;
      try {
        const data = await announcementRequest();
        if (serial !== announcementLoadSerial || !loginView.classList.contains('hidden')) return;
        announcementItems = data.items; announcementOffset = data.offset; announcementTotal = data.total;
        renderAnnouncements();
      } catch (error) { if (serial === announcementLoadSerial) announcementError(error); }
    }

    async function mutateAnnouncement(body) {
      announcementBusy = true;
      ++announcementLoadSerial;
      announcementElement('form').querySelectorAll('button,input,textarea').forEach(el => el.disabled = true);
      announcementElement('new').disabled = true;
      renderAnnouncements(); setMessage('announcement-error', ''); setMessage('announcement-status', '');
      try {
        const session = await fetch('/api/admin/data-session', {credentials: 'same-origin', cache: 'no-store', signal: AbortSignal.timeout(12000)});
        if (session.status === 401) showLogin('');
        if (!session.ok) throw new Error('unauthorized');
        const {csrf_token} = await session.json();
        const result = await announcementRequest({method: 'POST', headers: {'Content-Type': 'application/json', 'X-CrossDesk-CSRF': csrf_token}, body: JSON.stringify(body)});
        if (body.action === 'delete') {
          editAnnouncement();
          setMessage('announcement-status', 'Announcement deleted.');
        } else {
          announcementEditing = {id: result.id, revision: result.revision, published: body.published};
          setMessage('announcement-status', 'Announcement saved.');
          announcementOffset = 0;
        }
        await loadAnnouncements();
      } catch (error) { announcementError(error); }
      finally {
        announcementBusy = false;
        announcementElement('form').querySelectorAll('button,input,textarea').forEach(el => el.disabled = false);
        announcementElement('new').disabled = false; renderAnnouncements();
      }
    }
    announcementElement('form').addEventListener('submit', async event => {
      event.preventDefault(); if (announcementBusy) return;
      const body = {...announcementEditing, title: announcementElement('title').value.trim(),
        body: announcementElement('body').value.trim(), published: event.submitter?.value === 'publish'};
      const bytes = new TextEncoder();
      if (!body.title || !body.body || bytes.encode(body.title).length > 240 || bytes.encode(body.body).length > 8000) {
        announcementError(new Error('invalid_announcement_text')); return;
      }
      await mutateAnnouncement(body);
    });
    announcementElement('delete').addEventListener('click', async () => {
      if (announcementBusy || !announcementEditing.id || announcementEditing.published) return;
      if (!confirm(t('Delete this announcement? This cannot be undone.'))) return;
      await mutateAnnouncement({action: 'delete', id: announcementEditing.id, revision: announcementEditing.revision});
    });
    announcementElement('new').addEventListener('click', () => editAnnouncement());
    announcementElement('refresh').addEventListener('click', loadAnnouncements);
    announcementElement('prev').addEventListener('click', () => { announcementOffset = Math.max(0, announcementOffset - 20); loadAnnouncements(); });
    announcementElement('next').addEventListener('click', () => { announcementOffset += 20; loadAnnouncements(); });

    const riskElement = id => document.getElementById(`risk-${id}`);
    let riskItems = [], riskOffset = 0, riskTotal = 0, riskSerial = 0;
    let riskBusy = false, riskStale = true, riskLoading = false, riskReloadPending = false, riskLoadError = false;
    function riskWait(seconds) {
      if (!seconds) return '—';
      const units = language === 'zh' ? ['天', '小时', '分钟', '秒'] : ['d', 'h', 'm', 's'];
      const sizes = [86400, 3600, 60, 1];
      const index = sizes.findIndex(size => seconds >= size);
      return `${Math.ceil(seconds / sizes[index])} ${units[index]}`;
    }
    function riskReason(item) {
      const labels = {device_login: 'Device login', remote_connection: 'Remote connection',
        member_query: 'Member query', device_key_binding: 'Initial device key binding'};
      const operations = (item.operations || []).map(operation => t(labels[operation] || 'Unknown operation'));
      const notes = [];
      if (item.failures > 0) notes.push(operations.length
        ? t('Password verification failed: {operations}', {operations: operations.join(language === 'zh' ? '、' : ', ')})
        : t('Password verification failed'));
      if (item.reason) notes.push(item.reason);
      return notes.join('\n') || '—';
    }
    function renderRisk() {
      const rows = riskElement('rows');
      const focused = document.activeElement?.dataset.riskKey;
      rows.replaceChildren();
      for (const item of riskItems) {
        const row = document.createElement('tr');
        const target = document.createElement('td');
        const name = document.createElement('span'); name.className = 'risk-target'; name.textContent = item.scope === 'pair' ? `${item.source} → ${item.destination}` : item.target;
        const kind = document.createElement('span'); kind.className = 'risk-target-kind'; kind.textContent = t((item.source_scope || item.scope) === 'ip' ? 'Source IP' : 'Controller ID');
        target.append(name, kind); row.append(target);
        const state = document.createElement('td'), badge = document.createElement('span');
        badge.className = `risk-state${item.retry_after > 0 ? ' restricted' : ''}`;
        badge.textContent = t(item.manual ? 'Manual restriction' : item.retry_after > 0 ? 'Automatic cooldown' : 'Observing');
        state.append(badge); row.append(state);
        const failures = document.createElement('td'); failures.textContent = `${item.failures} / ${item.threshold}`; row.append(failures);
        const remaining = document.createElement('td'); remaining.textContent = riskWait(item.retry_after);
        if (item.expires_at) remaining.title = t('Ends at {time}', {time: new Date(item.expires_at * 1000).toLocaleString(locale())});
        row.append(remaining);
        const reason = document.createElement('td'); reason.className = 'risk-reason'; reason.textContent = riskReason(item); row.append(reason);
        const actions = document.createElement('td'), clear = document.createElement('button');
        clear.type = 'button'; clear.className = 'danger'; clear.dataset.riskKey = `${item.scope}:${item.target}`;
        clear.disabled = riskBusy || riskStale;
        clear.textContent = t(item.manual || item.retry_after > 0 ? 'Clear restriction' : 'Clear record');
        clear.addEventListener('click', () => mutateRisk({action: 'clear', scope: item.scope, target: item.target}));
        actions.append(clear); row.append(actions); rows.append(row);
      }
      if (!riskItems.length) {
        const row = document.createElement('tr'), cell = document.createElement('td');
        cell.colSpan = 6; cell.className = 'muted'; cell.textContent = t('No matching risk records'); row.append(cell); rows.append(row);
      }
      if (focused) Array.from(rows.querySelectorAll('button')).find(button => button.dataset.riskKey === focused)?.focus({preventScroll: true});
      riskElement('page-info').textContent = `${riskTotal ? riskOffset + 1 : 0}–${Math.min(riskOffset + 50, riskTotal)} / ${riskTotal}`;
      riskElement('prev').disabled = riskBusy || riskOffset === 0;
      riskElement('next').disabled = riskBusy || riskOffset + 50 >= riskTotal;
      riskElement('refresh').disabled = riskBusy;
    }
    function riskError(error) {
      const messages = {invalid_risk_target: 'Invalid controller ID or IP address.',
        invalid_risk_rule: 'Invalid restriction duration or reason.',
        risk_rule_not_saved: 'Unable to save the rule. The rule limit may have been reached.'};
      setMessage('risk-error', messages[error.message] || 'Unable to load or update risk controls. Refresh and retry.');
    }
    async function riskRequest(url, options = {}) {
      const response = await fetch(url, {...options, credentials: 'same-origin', cache: 'no-store', signal: AbortSignal.timeout(12000)});
      if (response.status === 401) { showLogin(''); throw new Error('unauthorized'); }
      const result = await response.json();
      if (!response.ok) throw new Error(result.error || 'risk_unavailable');
      return result;
    }
    async function loadRisk() {
      if (currentPage !== 'risk' || document.hidden || !loginView.classList.contains('hidden') || riskBusy) return;
      if (riskLoading) { riskReloadPending = true; return; }
      const serial = ++riskSerial; riskLoading = true;
      try {
        const params = new URLSearchParams({offset: riskOffset, search: riskElement('search').value.trim(),
          scope: riskElement('filter-scope').value, kind: riskElement('filter-kind').value});
        const data = await riskRequest(`/api/admin/risk?${params}`);
        if (serial !== riskSerial || !loginView.classList.contains('hidden')) return;
        riskItems = data.items; riskTotal = data.total; riskOffset = data.offset; riskStale = false;
        for (const field of ['total', 'restricted', 'manual']) riskElement(field).textContent = data[field];
        if (riskLoadError) { setMessage('risk-error', ''); riskLoadError = false; }
        renderRisk();
      } catch (error) { if (serial === riskSerial) { riskLoadError = true; riskStale = true; riskError(error); renderRisk(); } }
      finally { riskLoading = false; if (riskReloadPending) { riskReloadPending = false; loadRisk(); } }
    }
    async function mutateRisk(body) {
      if (riskBusy) return;
      riskBusy = true; riskLoadError = false; ++riskSerial;
      riskElement('form').querySelectorAll('button,input,select').forEach(element => element.disabled = true);
      renderRisk(); setMessage('risk-error', ''); setMessage('risk-status', '');
      try {
        const session = await riskRequest('/api/admin/data-session');
        await riskRequest('/api/admin/risk', {method: 'POST', headers: {'Content-Type': 'application/json', 'X-CrossDesk-CSRF': session.csrf_token}, body: JSON.stringify(body)});
        if (!loginView.classList.contains('hidden')) return;
        if (body.action === 'restrict') { riskElement('target').value = ''; riskElement('reason').value = ''; riskOffset = 0; }
        setMessage('risk-status', body.action === 'restrict' ? 'Restriction saved.' : 'Restriction cleared. New failures can trigger limits again.');
      } catch (error) { if (loginView.classList.contains('hidden')) riskError(error); }
      finally {
        riskBusy = false; riskStale = true;
        riskElement('form').querySelectorAll('button,input,select').forEach(element => element.disabled = false);
        renderRisk(); loadRisk();
      }
    }
    riskElement('form').addEventListener('submit', event => {
      event.preventDefault();
      mutateRisk({action: 'restrict', scope: riskElement('scope').value, target: riskElement('target').value.trim(),
        duration_seconds: Number(riskElement('duration').value), reason: riskElement('reason').value.trim()});
    });
    riskElement('refresh').addEventListener('click', loadRisk);
    riskElement('prev').addEventListener('click', () => { ++riskSerial; riskOffset = Math.max(0, riskOffset - 50); loadRisk(); });
    riskElement('next').addEventListener('click', () => { ++riskSerial; riskOffset += 50; loadRisk(); });
    let riskSearchTimer;
    riskElement('search').addEventListener('input', () => {
      ++riskSerial; clearTimeout(riskSearchTimer);
      riskSearchTimer = setTimeout(() => { riskOffset = 0; loadRisk(); }, 250);
    });
    for (const id of ['filter-scope', 'filter-kind']) riskElement(id).addEventListener('change', () => { ++riskSerial; riskOffset = 0; loadRisk(); });

    const accountsElement = id => document.getElementById(`accounts-${id}`);
    const svgNamespace = 'http://www.w3.org/2000/svg';
    let accountsItems = [], accountsSerial = 0, accountsBusy = false, accountsLoading = false;
    let accountsResetUser = null, accountsResetDraft = '', accountsResetError = '';
    // Revealed passwords live only in this tab: username -> {password, shown, unavailable}.
    const accountsReveals = new Map();
    function validAccountPassword(password) {
      return password.length >= 8 && password.length <= 128 && /[a-z]/i.test(password) && /[0-9]/.test(password);
    }
    function passwordToggleIcon(revealed) {
      const svg = document.createElementNS(svgNamespace, 'svg');
      const attributes = {class: 'icon', viewBox: '0 0 24 24', fill: 'none', stroke: 'currentColor',
        'stroke-width': '1.7', 'stroke-linecap': 'round', 'stroke-linejoin': 'round', 'aria-hidden': 'true'};
      for (const [name, value] of Object.entries(attributes)) svg.setAttribute(name, value);
      const shapes = revealed
        ? [['path', {d: 'M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z'}], ['circle', {cx: '12', cy: '12', r: '3'}]]
        : [['path', {d: 'M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19m-6.72-1.07a3 3 0 1 1-4.24-4.24'}],
           ['line', {x1: '1', y1: '1', x2: '23', y2: '23'}]];
      for (const [tag, shapeAttributes] of shapes) {
        const shape = document.createElementNS(svgNamespace, tag);
        for (const [name, value] of Object.entries(shapeAttributes)) shape.setAttribute(name, value);
        svg.append(shape);
      }
      return svg;
    }
    function renderPasswordToggle(button, revealed) {
      const key = revealed ? 'Hide password' : 'Show password';
      button.dataset.i18nAriaLabel = key;
      button.dataset.i18nTitle = key;
      button.setAttribute('aria-label', t(key));
      button.setAttribute('title', t(key));
      button.setAttribute('aria-pressed', String(revealed));
      button.replaceChildren(passwordToggleIcon(revealed));
    }
    function bindPasswordToggle(button, input) {
      renderPasswordToggle(button, input.type === 'text');
      button.addEventListener('click', () => {
        const revealed = input.type === 'password';
        input.type = revealed ? 'text' : 'password';
        renderPasswordToggle(button, revealed);
      });
    }
    async function accountsRequest(url, options = {}) {
      const response = await fetch(url, {...options, credentials: 'same-origin', cache: 'no-store', signal: AbortSignal.timeout(12000)});
      if (response.status === 401) { showLogin(''); throw new Error('unauthorized'); }
      const result = await response.json();
      if (!response.ok) throw new Error(result.error || 'accounts_unavailable');
      return result;
    }
    function focusAccountResetTrigger(username) {
      if (!username) return;
      for (const button of accountsElement('rows').querySelectorAll('button[data-account-reset]')) {
        if (button.dataset.accountReset === username) { button.focus(); return; }
      }
    }
    function closeAccountReset() {
      const previous = accountsResetUser;
      accountsResetUser = null; accountsResetDraft = ''; accountsResetError = '';
      renderAccounts();
      focusAccountResetTrigger(previous);
    }
    function accountResetRow(item) {
      const row = document.createElement('tr');
      row.className = 'accounts-reset-row';
      const cell = document.createElement('td');
      cell.colSpan = 5;
      const form = document.createElement('form');
      form.className = 'accounts-reset';
      const label = document.createElement('label');
      label.className = 'accounts-reset-label';
      const caption = document.createElement('span');
      caption.textContent = t('Set a new password for {username}', {username: item.username});
      const field = document.createElement('span');
      field.className = 'accounts-password-field';
      const input = document.createElement('input');
      input.id = 'accounts-reset-password';
      input.type = 'password'; input.minLength = 8; input.maxLength = 128;
      input.autocomplete = 'new-password'; input.value = accountsResetDraft;
      input.disabled = accountsBusy;
      input.setAttribute('aria-label', t('New password'));
      const toggle = document.createElement('button');
      toggle.type = 'button'; toggle.className = 'password-toggle';
      bindPasswordToggle(toggle, input);
      field.append(input, toggle);
      label.append(caption, field);
      const actions = document.createElement('div');
      actions.className = 'accounts-reset-actions';
      const confirmButton = document.createElement('button');
      confirmButton.type = 'submit'; confirmButton.className = 'primary';
      confirmButton.textContent = t('Confirm'); confirmButton.disabled = accountsBusy;
      const cancelButton = document.createElement('button');
      cancelButton.type = 'button'; cancelButton.textContent = t('Cancel');
      cancelButton.disabled = accountsBusy;
      actions.append(confirmButton, cancelButton);
      const error = document.createElement('div');
      error.id = 'accounts-reset-error'; error.className = 'error';
      error.setAttribute('role', 'alert');
      form.append(label, actions, error);
      cell.append(form); row.append(cell);
      input.addEventListener('input', () => {
        accountsResetDraft = input.value;
        accountsResetError = '';
        setMessage('accounts-reset-error', '');
      });
      form.addEventListener('submit', event => {
        event.preventDefault();
        if (accountsBusy) return;
        const password = input.value;
        if (!validAccountPassword(password)) {
          accountsResetError = 'Invalid account name or password.';
          setMessage('accounts-reset-error', accountsResetError);
          input.focus();
          return;
        }
        mutateAccount({action: 'reset', username: item.username, password});
      });
      cancelButton.addEventListener('click', closeAccountReset);
      form.addEventListener('keydown', event => {
        if (event.key !== 'Escape') return;
        event.preventDefault(); closeAccountReset();
      });
      return {row, input};
    }
    function renderAccounts() {
      const rows = accountsElement('rows');
      const focused = document.activeElement;
      const restoreFocus = Boolean(focused && focused.id === 'accounts-reset-password');
      const caret = restoreFocus ? focused.selectionStart : null;
      rows.replaceChildren();
      let resetInput = null;
      for (const item of accountsItems) {
        const row = document.createElement('tr');
        const name = document.createElement('td'); name.textContent = item.username; row.append(name);
        const password = document.createElement('td');
        password.className = 'accounts-password-cell';
        const reveal = accountsReveals.get(item.username);
        const unavailable = Boolean(reveal && reveal.unavailable) || item.password_revealable === false;
        const value = document.createElement('span');
        value.className = 'accounts-password-value';
        if (reveal && reveal.password) {
          value.textContent = reveal.shown ? reveal.password : '••••••••';
          if (reveal.shown) value.classList.add('revealed');
        } else {
          value.textContent = '—';
          value.classList.add('muted');
        }
        const revealButton = document.createElement('button');
        revealButton.type = 'button';
        revealButton.className = 'password-toggle accounts-reveal';
        revealButton.dataset.accountReveal = item.username;
        revealButton.disabled = accountsBusy || unavailable;
        renderPasswordToggle(revealButton, Boolean(reveal && reveal.shown));
        if (unavailable) {
          const unavailableText = t('Not available for accounts created before this version.');
          revealButton.dataset.i18nTitle = 'Not available for accounts created before this version.';
          revealButton.setAttribute('title', unavailableText);
          revealButton.setAttribute('aria-label', unavailableText);
        }
        revealButton.addEventListener('click', () => toggleAccountPassword(item.username));
        password.append(value, revealButton);
        row.append(password);
        const devices = document.createElement('td');
        const count = typeof item.device_count === 'number' ? item.device_count : (item.devices ? item.devices.length : 0);
        const boundLink = document.createElement('a');
        boundLink.href = `/admin/accounts/${encodeURIComponent(item.username)}/contacts`;
        boundLink.textContent = String(count);
        devices.append(boundLink); row.append(devices);
        const created = document.createElement('td');
        created.textContent = new Date(item.created_at * 1000).toLocaleString(locale()); row.append(created);
        const actions = document.createElement('td');
        const reset = document.createElement('button');
        reset.type = 'button'; reset.textContent = t('Reset password');
        reset.disabled = accountsBusy;
        reset.dataset.accountReset = item.username;
        reset.setAttribute('aria-expanded', String(accountsResetUser === item.username));
        reset.addEventListener('click', () => {
          accountsResetUser = item.username; accountsResetDraft = ''; accountsResetError = '';
          setMessage('accounts-error', '');
          renderAccounts();
          const field = accountsElement('reset-password');
          if (field) field.focus();
        });
        const remove = document.createElement('button');
        remove.type = 'button'; remove.className = 'danger'; remove.textContent = t('Delete');
        remove.disabled = accountsBusy;
        remove.addEventListener('click', () => {
          if (!confirm(t('Delete account {username}? Its devices will be unbound.', {username: item.username}))) return;
          mutateAccount({action: 'delete', username: item.username});
        });
        actions.append(reset, remove); row.append(actions); rows.append(row);
        if (item.username === accountsResetUser) {
          const resetRow = accountResetRow(item);
          rows.append(resetRow.row);
          if (accountsResetError) setMessage('accounts-reset-error', accountsResetError);
          resetInput = resetRow.input;
        }
      }
      accountsElement('empty').classList.toggle('hidden', accountsItems.length > 0);
      if (restoreFocus && resetInput) {
        resetInput.focus();
        if (caret != null) {
          try { resetInput.setSelectionRange(caret, caret); } catch (_) {}
        }
      }
    }
    async function toggleAccountPassword(username) {
      const state = accountsReveals.get(username);
      if (state && state.password) {
        accountsReveals.set(username, {...state, shown: !state.shown});
        renderAccounts();
        return;
      }
      if (accountsBusy) return;
      try {
        const session = await accountsRequest('/api/admin/data-session');
        const data = await accountsRequest(
          `/api/admin/accounts/${encodeURIComponent(username)}/password/reveal`,
          {method: 'POST', headers: {'X-CrossDesk-CSRF': session.csrf_token}});
        accountsReveals.set(username, {password: data.password, shown: true, unavailable: false});
        setMessage('accounts-error', '');
      } catch (error) {
        if (error && error.message === 'password_unavailable') {
          accountsReveals.set(username, {password: null, shown: false, unavailable: true});
          setMessage('accounts-error', 'Not available for accounts created before this version.');
        } else {
          accountsError(error);
        }
      }
      renderAccounts();
    }
    function accountErrorKey(error) {
      const messages = {invalid_account: 'Invalid account name or password.',
        account_exists: 'This account already exists.',
        account_not_found: 'This account does not exist.'};
      return messages[error.message] || 'Unable to load or update accounts. Refresh and retry.';
    }
    function accountsError(error) {
      setMessage('accounts-error', accountErrorKey(error));
    }
    async function loadAccounts() {
      if (currentPage !== 'accounts' || document.hidden || !loginView.classList.contains('hidden') || accountsBusy) return;
      if (accountsLoading) return;
      const serial = ++accountsSerial; accountsLoading = true;
      try {
        const data = await accountsRequest('/api/admin/accounts');
        if (serial !== accountsSerial || !loginView.classList.contains('hidden')) return;
        accountsItems = data.accounts;
        const names = new Set(accountsItems.map(item => item.username));
        for (const name of [...accountsReveals.keys()]) if (!names.has(name)) accountsReveals.delete(name);
        setMessage('accounts-error', '');
        renderAccounts();
      } catch (error) { if (serial === accountsSerial) { accountsError(error); renderAccounts(); } }
      finally { accountsLoading = false; }
    }
    async function mutateAccount(body) {
      if (accountsBusy) return;
      accountsBusy = true; ++accountsSerial;
      accountsElement('form').querySelectorAll('button,input').forEach(element => element.disabled = true);
      renderAccounts(); setMessage('accounts-error', ''); setMessage('accounts-status', '');
      if (body.action === 'reset') { accountsResetError = ''; setMessage('accounts-reset-error', ''); }
      try {
        const session = await accountsRequest('/api/admin/data-session');
        const headers = {'Content-Type': 'application/json', 'X-CrossDesk-CSRF': session.csrf_token};
        if (body.action === 'create') {
          await accountsRequest('/api/admin/accounts', {method: 'POST', headers, body: JSON.stringify({username: body.username, password: body.password})});
          accountsElement('username').value = ''; accountsElement('password').value = '';
          accountsElement('password').type = 'password';
          renderPasswordToggle(accountsElement('password-toggle'), false);
          setMessage('accounts-status', 'Account created.');
        } else if (body.action === 'reset') {
          await accountsRequest(`/api/admin/accounts/${encodeURIComponent(body.username)}/password`, {method: 'POST', headers, body: JSON.stringify({password: body.password})});
          accountsResetUser = null; accountsResetDraft = ''; accountsResetError = '';
          accountsReveals.delete(body.username);
          setMessage('accounts-status', 'Password reset.');
        } else {
          await accountsRequest(`/api/admin/accounts/${encodeURIComponent(body.username)}`, {method: 'DELETE', headers});
          if (body.username === accountsResetUser) { accountsResetUser = null; accountsResetDraft = ''; accountsResetError = ''; }
          accountsReveals.delete(body.username);
          setMessage('accounts-status', 'Account deleted.');
        }
        if (!loginView.classList.contains('hidden')) return;
      } catch (error) {
        if (!loginView.classList.contains('hidden')) return;
        if (body.action === 'reset' && accountsResetUser) accountsResetError = accountErrorKey(error);
        else accountsError(error);
      }
      finally {
        accountsBusy = false;
        accountsElement('form').querySelectorAll('button,input').forEach(element => element.disabled = false);
        renderAccounts(); loadAccounts();
      }
    }
    accountsElement('form').addEventListener('submit', event => {
      event.preventDefault();
      const username = accountsElement('username').value.toLowerCase().trim();
      const password = accountsElement('password').value;
      const nameOk = /^[a-z0-9_.-]{3,32}$/.test(username);
      if (!nameOk || !validAccountPassword(password)) { accountsError({message: 'invalid_account'}); return; }
      mutateAccount({action: 'create', username, password});
    });
    bindPasswordToggle(accountsElement('password-toggle'), accountsElement('password'));

    // ---- Per-account address book (/admin/accounts/<name>/contacts) ---------
    const contactsElement = id => document.getElementById(`contacts-${id}`);
    function contactsAccountElement() {
      contactsElement('account').textContent = contactsAccount ? ` — ${contactsAccount}` : '';
    }
    let contactsItems = []; let contactsBusy = false; let contactsLoading = false; let contactsSerial = 0;
    // device_id -> {alias, group} current input values; render keeps focus by
    // never rebuilding while the user types.
    const contactsEdits = new Map();
    const validContactLabel = value => new TextEncoder().encode(value).length <= 32 && !/[\u0000-\u001f\u007f]/.test(value);
    function contactsErrorKey(error) {
      const messages = {invalid_account: 'Invalid account name or password.',
        account_not_found: 'This account does not exist.',
        contact_not_found: 'Unable to load or update contacts. Refresh and retry.'};
      return messages[error && error.message] || 'Unable to load or update contacts. Refresh and retry.';
    }
    function contactsError(error) {
      setMessage('contacts-error', contactsErrorKey(error));
    }
    async function loadContacts() {
      if (currentPage !== 'contacts' || document.hidden || !loginView.classList.contains('hidden') || contactsBusy) return;
      if (contactsLoading) return;
      if (!/^[a-z0-9_.-]{3,32}$/.test(contactsAccount)) {
        contactsError({message: 'invalid_account'}); renderContacts(); return;
      }
      const serial = ++contactsSerial; contactsLoading = true;
      try {
        const data = await accountsRequest(`/api/admin/accounts/${encodeURIComponent(contactsAccount)}/contacts`);
        if (serial !== contactsSerial || !loginView.classList.contains('hidden')) return;
        contactsItems = data.contacts;
        for (const key of [...contactsEdits.keys()]) {
          if (!contactsItems.some(item => item.device_id === key)) contactsEdits.delete(key);
        }
        setMessage('contacts-error', '');
        renderContacts();
      } catch (error) { if (serial === contactsSerial) { contactsError(error); renderContacts(); } }
      finally { contactsLoading = false; }
    }
    function contactChanged(item) {
      const draft = contactsEdits.get(item.device_id);
      return Boolean(draft) && (draft.alias !== item.alias || draft.group !== item.group_name);
    }
    function markContactChanged(deviceId) {
      const button = contactsElement('rows').querySelector(`button[data-contact-save="${deviceId}"]`);
      const item = contactsItems.find(entry => entry.device_id === deviceId);
      if (button && item) button.disabled = contactsBusy || !contactChanged(item);
    }
    function renderContacts() {
      const rows = contactsElement('rows');
      rows.replaceChildren();
      for (const item of contactsItems) {
        const draft = contactsEdits.get(item.device_id) || {alias: item.alias, group: item.group_name};
        contactsEdits.set(item.device_id, draft);
        const row = document.createElement('tr');
        const device = document.createElement('td'); device.textContent = item.device_id; row.append(device);
        const relation = document.createElement('td');
        const badge = document.createElement('span');
        badge.className = `badge ${item.relation === 'member' ? 'active' : 'offline'}`;
        badge.textContent = t(item.relation === 'member' ? 'Bound' : 'Visited');
        relation.append(badge); row.append(relation);
        for (const [field, label] of [['alias', 'Alias'], ['group', 'Group']]) {
          const cell = document.createElement('td');
          const input = document.createElement('input');
          input.type = 'text'; input.maxLength = 32; input.value = draft[field];
          input.setAttribute('aria-label', `${label} ${item.device_id}`);
          input.dataset.contactField = field; input.dataset.contactDevice = item.device_id;
          input.addEventListener('input', () => { draft[field] = input.value; markContactChanged(item.device_id); });
          cell.append(input); row.append(cell);
        }
        const seen = document.createElement('td');
        seen.textContent = new Date(item.first_seen_at * 1000).toLocaleString(locale()); row.append(seen);
        const last = document.createElement('td');
        last.textContent = item.last_connected_at ? new Date(item.last_connected_at * 1000).toLocaleString(locale()) : '—'; row.append(last);
        const status = document.createElement('td');
        status.textContent = item.online ? t('Online') : t('Offline');
        status.className = 'muted'; row.append(status);
        const actions = document.createElement('td');
        const save = document.createElement('button');
        save.type = 'button'; save.textContent = t('Save');
        save.dataset.contactSave = item.device_id;
        save.disabled = contactsBusy || !contactChanged(item);
        save.addEventListener('click', () => saveContact(item.device_id));
        const remove = document.createElement('button');
        remove.type = 'button'; remove.textContent = t('Remove');
        if (item.relation === 'member') remove.classList.add('danger');
        remove.disabled = contactsBusy;
        remove.addEventListener('click', () => removeContact(item));
        actions.append(save, remove); row.append(actions);
        rows.append(row);
      }
      contactsElement('empty').classList.toggle('hidden', contactsItems.length > 0);
    }
    function setContactsBusy(busy) {
      contactsBusy = busy;
      contactsElement('rows').querySelectorAll('button,input').forEach(element => element.disabled = busy);
      renderContacts();
    }
    async function saveContact(deviceId) {
      if (contactsBusy) return;
      const item = contactsItems.find(entry => entry.device_id === deviceId);
      if (!item) return;
      const draft = contactsEdits.get(deviceId) || {alias: item.alias, group: item.group_name};
      if (!validContactLabel(draft.alias) || !validContactLabel(draft.group)) {
        contactsError({message: 'invalid_contact_label'}); return;
      }
      setContactsBusy(true);
      setMessage('contacts-error', ''); setMessage('contacts-status', '');
      try {
        const session = await accountsRequest('/api/admin/data-session');
        await accountsRequest(
          `/api/admin/accounts/${encodeURIComponent(contactsAccount)}/contacts/${encodeURIComponent(deviceId)}`,
          {method: 'POST', headers: {'Content-Type': 'application/json', 'X-CrossDesk-CSRF': session.csrf_token},
           body: JSON.stringify({alias: draft.alias, group: draft.group})});
        setMessage('contacts-status', 'Contact saved.');
        if (!loginView.classList.contains('hidden')) return;
      } catch (error) {
        if (!loginView.classList.contains('hidden')) return;
        contactsError(error);
      }
      finally { setContactsBusy(false); }
      loadContacts();
    }
    async function removeContact(item) {
      if (contactsBusy) return;
      const member = item.relation === 'member';
      const confirmText = member
        ? t('Remove bound device {device}? This unbinds it, clears its login key, reconnect credential and captcha ticket, and disconnects it.', {device: item.device_id})
        : t('Remove visited device {device} from this address book?', {device: item.device_id});
      if (!confirm(confirmText)) return;
      setContactsBusy(true);
      setMessage('contacts-error', ''); setMessage('contacts-status', '');
      try {
        const session = await accountsRequest('/api/admin/data-session');
        await accountsRequest(
          `/api/admin/accounts/${encodeURIComponent(contactsAccount)}/contacts/${encodeURIComponent(item.device_id)}?relation=${item.relation}`,
          {method: 'DELETE', headers: {'X-CrossDesk-CSRF': session.csrf_token}});
        contactsEdits.delete(item.device_id);
        setMessage('contacts-status', member ? 'Bound device removed and revoked.' : 'Visited device removed.');
        if (!loginView.classList.contains('hidden')) return;
      } catch (error) {
        if (!loginView.classList.contains('hidden')) return;
        contactsError(error);
      }
      finally { setContactsBusy(false); }
      loadContacts();
    }
    contactsElement('refresh').addEventListener('click', loadContacts);
    accountsElement('refresh').addEventListener('click', loadAccounts);

    dataElement('query-form').addEventListener('submit', queryDeviceData);
    for (const id of ['device-id', 'request-ref']) dataElement(id).addEventListener('input', () => resetDeviceData(false));
    dataElement('scope').addEventListener('change', () => { dataElement('confirm-id').value = ''; renderDataPreview(); });
    dataElement('export').addEventListener('click', () => runDeviceDataAction('export'));
    dataElement('cleanup').addEventListener('click', () => runDeviceDataAction('cleanup'));
    renderDataPreview();
    translatePage();
    updateRefreshTime();
    applyDeviceCounts();
    applyDeviceKindCounts();
    refreshStats().then((ok) => {
      if (ok) showDashboard();
      else showLogin('');
    }).catch(() => showLogin(''));
