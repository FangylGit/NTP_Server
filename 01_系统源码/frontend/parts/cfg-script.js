// ---- 系统配置 ----
async function loadConfig(){  /* 定义前端函数 */
  try{  /* 前端异常捕获块 */
    const r = await api('/api/config');  /* 发起 HTTP 请求 */
    if(r.status===401){ window.location.href='/login'; return; }  /* 前端条件判断 */
    const d = await r.json();
    $('cfgClockSource').value = d.clock_source || 'upstream';
    renderUpstreamList(d.upstream_servers || '');  /* 上游源：每行一个（空行忽略）*/
    $('cfgSyncInterval').value = d.sync_interval || 300;
    $('cfgSyncSamples').value = d.sync_samples ?? 4;
    $('cfgSyncTimeout').value = d.sync_timeout ?? 3.0;
    $('cfgMaxAcceptOffset').value = d.max_accept_offset ?? 1.0;
    $('cfgMaxRejectOffset').value = d.max_reject_offset ?? 86400;
    $('cfgStepThreshold').value = d.clock_step_threshold ?? 0.5;
    $('cfgStratum').value = d.stratum || 3;
    updateStratumDesc();
    $('cfgClientTimeout').value = d.client_timeout ?? 900;
    $('cfgRetention').value = d.log_retention_days ?? 30;
    $('cfgMaxLogRows').value = d.max_log_rows ?? 100000;
    $('cfgLogLevel').value = d.log_level || 'INFO';
    $('cfgLogMaxSize').value = d.log_max_size_mb ?? 10;
    $('cfgLogMaxFiles').value = d.log_max_files ?? 5;
    $('cfgLogEventlog').value = String(d.log_eventlog !== false);
    $('cfgAlarmSyncFail').value = d.alarm_sync_fail_threshold ?? 3;
    $('cfgAlarmOffsetMs').value = d.alarm_offset_threshold_ms ?? 100;
    $('cfgAlarmWebhook').value = d.alarm_webhook || '';
    $('cfgAlarmFile').value = d.alarm_file || 'logs/alarm.log';
    $('cfgAlarmStepAfter').value = d.alarm_offset_step_after ?? 0;
    $('cfgAlarmChannel').value = d.alarm_channel || 'auto';
    $('cfgAlarmDedup').value = d.alarm_dedup_minutes ?? 10;
    $('cfgSmtpHost').value = d.alarm_smtp_host || '';
    $('cfgSmtpPort').value = d.alarm_smtp_port ?? 465;
    $('cfgSmtpUser').value = d.alarm_smtp_user || '';
    $('cfgSmtpPassword').value = '';  // SMTP 密码不回显，留空表示不修改
    $('cfgSmtpTo').value = d.alarm_smtp_to || '';
    $('cfgSmtpTls').value = String(d.alarm_smtp_tls !== false);
    $('cfgSlewEnabled').value = String(d.clock_slew_enabled !== false);
    $('cfgSlewMaxPpm').value = d.clock_slew_max_ppm ?? 200;
    $('cfgHoldoverEnabled').value = String(d.holdover_enabled !== false);
    $('cfgHoldoverMaxHours').value = d.holdover_max_hours ?? 8;
    $('cfgTamperEnabled').value = String(d.tamper_check_enabled !== false);
    $('cfgTamperThreshold').value = d.tamper_threshold_s ?? 2.0;
    $('cfgDisplayTz').value = d.display_tz_offset ?? 8;
    $('cfgDisplayDst').value = String(d.display_dst === true);
    $('cfgNtpAuthEnabled').value = String(d.ntp_auth_enabled === true);
    $('cfgNtpAuthMode').value = d.ntp_auth_mode || 'optional';
    $('cfgNtpAuthKeys').value = '';  // 密钥不回显，留空表示不修改
    $('cfgRelayEnabled').value = String(d.relay_enabled === true);
    $('cfgRelayPort').value = d.relay_listen_port ?? 1124;
    $('cfgRelayTarget').value = d.relay_target || '';
    $('cfgRelay2Enabled').value = String(d.relay2_enabled === true);
    $('cfgRelay2Port').value = d.relay2_listen_port ?? 1125;
    $('cfgRelay2Target').value = d.relay2_target || '';
    $('cfgTlsEnabled').value = String(d.http_tls_enabled === true);
    $('cfgTlsCert').value = d.http_tls_cert || '';
    $('cfgMetricsEnabled').value = String(d.metrics_enabled !== false);
    $('cfgAdminUser').value = d.admin_user || 'admin';
    $('cfgAdminPassword').value = '';  // 密码不回显，留空表示不修改
    $('cfgSessionTimeout').value = d.session_timeout ?? 43200;
    $('cfgTrustedIps').value = d.trusted_ips || '';
    $('cfgLoginMaxFail').value = d.login_max_fail ?? 5;
    $('cfgLoginLockout').value = d.login_lockout_seconds ?? 300;
    /* 默认关闭：只有明确为 true / "true" 才算启用，字段缺失或旧值一律按停用回填 */
    $('cfgModbusEnabled').value = String(d.modbus_enabled === true || d.modbus_enabled === 'true');
    $('cfgModbusPort').value = d.modbus_port ?? 5020;
    $('cfgModbusUnitId').value = d.modbus_unit_id ?? 1;
    $('cfgModbusBaseAddr').value = d.modbus_base_addr ?? 0;
    $('cfgModbusMaxConns').value = d.modbus_max_connections ?? 32;
    $('cfgModbusMaxConnPerIp').value = d.modbus_max_conn_per_ip ?? 4;
    $('cfgModbusRateLimit').value = d.modbus_rate_limit ?? 60;
    $('cfgModbusRateWindow').value = d.modbus_rate_window ?? 1.0;
    loadExtConfig();  /* 扩展能力配置：清单+当前值由后端 schema 提供，动态渲染 */
  }catch(e){}
}
/* ---- 扩展能力配置：由后端 schema 动态渲染（v1.2.15 新增）----
   本页其余字段是手写的三处硬编码；这一块改为「按后端清单渲染 + 统一收集保存」，
   新增配置项只改后端一处即可，从根上消除"界面能改、实际存不下去"的漏改类型。 */
let extCfgFields = [];  /* 动态字段清单（含 key/type/secret），保存时统一收集 */
function extInputId(key){ return 'extCfg_' + key; }  /* 动态控件的 DOM id */
function renderExtConfig(groups){  /* 按后端清单生成表单控件 */
  const box = $('cfgExtBody');
  extCfgFields = [];
  if(!groups || !groups.length){ box.textContent = '无扩展配置项'; return; }
  /* 参考系统配置二级页签的逻辑：每个分组一枚子页签（SNMP/参考源/PTP/Syslog/
     报表/双机冗余/IPv6 多播/访问控制/中继超时/HTTPS 证书），点选切换，
     默认显示第一组。控件 id 与收集逻辑不变——隐藏分组里的控件值照常回填/保存。 */
  let nav = '<div class="cfg-subnav" style="margin-bottom:12px;padding-bottom:10px">';
  let body = '';
  groups.forEach((g, gi)=>{
    nav += '<button type="button" class="cfg-subtab' + (gi === 0 ? ' active' : '') + '" data-ext="' + gi + '">' + esc(g.title) + '</button>';
    body += '<div class="ext-group' + (gi === 0 ? ' active' : '') + '" id="extGrp-' + gi + '">';
    body += '<div style="display:grid;grid-template-columns:repeat(auto-fill,minmax(240px,1fr));gap:12px">';
    g.fields.forEach(f=>{
      const id = extInputId(f.key);
      const base = 'width:100%;padding:6px 10px;border:1px solid var(--color-border);border-radius:6px;font-size:13px;background:var(--color-surface-card);color:var(--color-text-primary)';
      let ctl;
      if(f.options && f.options.length){  /* 枚举型 -> 下拉框（避免手打拼错导致"配了不生效"） */
        ctl = '<select id="' + id + '" style="' + base + '">'
            + f.options.map(o=>'<option value="' + o + '">' + o + '</option>').join('')
            + '</select>';
      }else if(f.type === 'bool'){  /* 布尔 -> 启用/停用下拉（值用字符串 true/false，后端 _coerce 认） */
        ctl = '<select id="' + id + '" style="' + base + '"><option value="true">启用</option><option value="false">停用</option></select>';
      }else if(f.type === 'int' || f.type === 'float'){  /* 数值 -> 数字框 */
        ctl = '<input type="number" ' + (f.type === 'float' ? 'step="0.1"' : '') + ' id="' + id + '" style="' + base + '">';
      }else if(f.secret){  /* 口令 -> 密码框，留空表示不修改 */
        ctl = '<input type="password" id="' + id + '" placeholder="留空表示不修改" style="' + base + '">';
      }else{
        ctl = '<input type="text" id="' + id + '" style="' + base + '">';
      }
      body += '<label class="k muted" style="display:block;margin-bottom:4px" for="' + id + '">' + esc(f.label)
            + (f.restart ? ' <span style="color:var(--color-danger);font-size:11px">需重启</span>' : '')
            + '</label>' + ctl
            + (f.hint ? '<div class="muted" style="font-size:11px;margin-top:3px">' + esc(f.hint) + '</div>' : '')
            + '</div>';
      extCfgFields.push(f);
    });
    body += '</div>';
  });
  box.innerHTML = nav + '</div>' + body;
  box.querySelectorAll('.cfg-subtab').forEach(btn=>{  /* 绑定分组页签点击事件 */
    btn.addEventListener('click', ()=>{
      box.querySelectorAll('.cfg-subtab').forEach(b=>b.classList.toggle('active', b === btn));  /* 更新选中态 */
      box.querySelectorAll('.ext-group').forEach(g=>g.classList.toggle('active', g.id === 'extGrp-' + btn.dataset.ext));  /* 切换分组显示 */
    });
  });
}
async function loadExtConfig(){  /* 拉取清单并回填当前值 */
  try{
    const r = await api('/api/config/schema');
    if(r.status === 401){ window.location.href = '/login'; return; }
    const d = await r.json();
    renderExtConfig(d.groups || []);
    (d.groups || []).forEach(g=>g.fields.forEach(f=>{
      const el = $(extInputId(f.key));
      if(!el){ return; }
      if(f.type === 'bool'){ el.value = (f.value === true || f.value === 'true') ? 'true' : 'false'; }
      else { el.value = (f.value === null || f.value === undefined) ? '' : f.value; }
    }));
  }catch(e){ $('cfgExtBody').textContent = '扩展配置加载失败：' + e; }
}
function collectExtConfig(body){  /* 把动态控件的值并入保存请求体 */
  extCfgFields.forEach(f=>{
    const el = $(extInputId(f.key));
    if(!el){ return; }
    const v = (el.value == null) ? '' : el.value;
    /* 数值框被清空时**跳过**而不是提交空串：后端 int("") 会抛错并让整次保存失败
       （一处手滑清空就把其它 50 项的修改一起丢掉）。空值语义上等于"不改这一项"。 */
    if((f.type === 'int' || f.type === 'float') && String(v).trim() === ''){ return; }
    body.append(f.key, v);
  });
}
function updateStratumDesc(){  /* 定义前端函数 */
  const n = parseInt($('cfgStratum').value, 10);
  const desc = $('stratumDesc');
  if(isNaN(n) || n < 1 || n > 15){ desc.textContent = '有效范围 1~15'; return; }  /* 前端条件判断 */
  const map = {
    1: '主时钟（原子钟 / GPS / 铯钟等一级时间源）',
    2: '次主时钟（直连主时钟）',
    3: '辅助时钟（常用默认，通过上游 NTP 同步）'
  };
  desc.textContent = map[n] || ('从时钟层级 ' + n + '（距离主时钟 ' + n + ' 跳）');
}
$('cfgStratum').addEventListener('input', updateStratumDesc);  /* 绑定前端事件 */
// ---- 上游 NTP 服务器：每行一个时钟源（可动态增删）----
// 保存侧仍提交 upstream_servers 单值（逗号分隔）—— config.ini 的存储契约与后端零改动，
// 这里只把录入方式从"一行逗号串"换成"每行一个"：现场加源不必重打整串（改错一个字符
// 就整份配置不生效），且能逐条看清配了哪几个源。
const UPSTREAM_PRESET_GROUP = ['ntp.aliyun.com', 'ntp.tencent.com', 'cn.pool.ntp.org'];  /* 一键填入的推荐组合（阿里云+腾讯云+NTP Pool）*/

function addUpstreamRow(value){  /* 追加一行时钟源（value 省略即空行）；返回该行输入框 */
  const box = $('cfgUpstreamList');
  if(!box) return null;
  const row = document.createElement('div');
  row.className = 'cfg-up-row';  /* CSS 样式类 */
  const inp = document.createElement('input');
  inp.type = 'text';
  inp.className = 'mono';
  inp.style.cssText = 'flex:1;min-width:220px;padding:6px 10px;border:1px solid var(--color-border);border-radius:6px;font-size:13px';
  inp.placeholder = '域名或 IP:端口，如 ntp.aliyun.com / 192.168.1.10:123';
  inp.value = value || '';
  const del = document.createElement('button');
  del.type = 'button';
  del.className = 'fbtn';
  del.textContent = '删除';
  del.title = '删除这一行';
  del.style.cssText = 'padding:6px 12px;flex:0 0 auto';
  del.addEventListener('click', () => {  /* 删行；删到空列表时保留一行，避免面板出现无处可填的空白 */
    row.remove();
    if(!$('cfgUpstreamList').querySelector('input')) addUpstreamRow('');
  });
  row.appendChild(inp);
  row.appendChild(del);
  box.appendChild(row);
  return inp;
}

function renderUpstreamList(csv){  /* 按当前配置值重建行列表（至少一行） */
  const box = $('cfgUpstreamList');
  if(!box) return;
  box.innerHTML = '';
  const items = String(csv || '').split(',').map(s => s.trim()).filter(Boolean);
  (items.length ? items : ['']).forEach(v => addUpstreamRow(v));
}

function collectUpstreamList(box){  /* 收集所有非空行 → 逗号分隔串（保存用；空行自动忽略）
                                       box 可传元素或元素 id，缺省取默认容器 */
  const el = (typeof box === 'string') ? $(box) : (box || $('cfgUpstreamList'));
  if(!el) return '';
  return Array.prototype.map.call(el.querySelectorAll('input'), i => i.value.trim())
    .filter(Boolean).join(', ');
}

function takeEmptyRow(){  /* 复用那一行空行（列表里只有空行时把新值填进去），避免凭空多出空白行 */
  const box = $('cfgUpstreamList');
  if(!box) return null;
  const inputs = box.querySelectorAll('input');
  if(inputs.length === 1 && !inputs[0].value.trim()) return inputs[0];
  return null;
}

function initUpstreamEditor(){  /* 绑定增行按钮与常用源下拉（页面初始化时调一次） */
  const addBtn = $('cfgUpstreamAdd');
  if(addBtn) addBtn.addEventListener('click', () => { const i = addUpstreamRow(''); if(i) i.focus(); });
  const preset = $('cfgUpstreamPreset');
  if(preset) preset.addEventListener('change', e => {  /* 选一个常用源 → 追加一行（多选即可配多个源） */
    const v = e.target.value;
    e.target.value = '';  // 复位，保证同一个源可再次选取
    if(!v) return;
    const slot = takeEmptyRow();
    if(slot){ slot.value = v; slot.focus(); } else { const i = addUpstreamRow(v); if(i) i.focus(); }
  });
  const groupBtn = $('cfgUpstreamPresetGroup');
  if(groupBtn) groupBtn.addEventListener('click', () => {  /* 一键填入推荐组合（已存在的源不重复加） */
    const have = collectUpstreamList($('cfgUpstreamList')).split(',').map(s => s.trim()).filter(Boolean);
    UPSTREAM_PRESET_GROUP.forEach(v => {
      if(have.indexOf(v) >= 0) return;
      const slot = takeEmptyRow();
      if(slot) slot.value = v; else addUpstreamRow(v);
    });
  });
}
async function saveConfig(){  /* 定义前端函数 */
  const btn = $('saveCfgBtn'), msg = $('cfgMsg');
  btn.disabled = true; btn.textContent = '保存中…'; msg.textContent = '';
  const body = new URLSearchParams({
    clock_source: $('cfgClockSource').value,
    upstream_servers: collectUpstreamList($('cfgUpstreamList')),
    sync_interval: $('cfgSyncInterval').value,
    sync_samples: $('cfgSyncSamples').value,
    sync_timeout: $('cfgSyncTimeout').value,
    max_accept_offset: $('cfgMaxAcceptOffset').value,
    max_reject_offset: $('cfgMaxRejectOffset').value,
    clock_step_threshold: $('cfgStepThreshold').value,
    stratum: $('cfgStratum').value,
    client_timeout: $('cfgClientTimeout').value,
    log_retention_days: $('cfgRetention').value,
    max_log_rows: $('cfgMaxLogRows').value,
    log_level: $('cfgLogLevel').value,
    log_max_size_mb: $('cfgLogMaxSize').value,
    log_max_files: $('cfgLogMaxFiles').value,
    log_eventlog: $('cfgLogEventlog').value,
    alarm_sync_fail_threshold: $('cfgAlarmSyncFail').value,
    alarm_offset_threshold_ms: $('cfgAlarmOffsetMs').value,
    alarm_webhook: $('cfgAlarmWebhook').value,
    alarm_file: $('cfgAlarmFile').value,
    alarm_offset_step_after: $('cfgAlarmStepAfter').value,
    alarm_channel: $('cfgAlarmChannel').value,
    alarm_dedup_minutes: $('cfgAlarmDedup').value,
    alarm_smtp_host: $('cfgSmtpHost').value,
    alarm_smtp_port: $('cfgSmtpPort').value,
    alarm_smtp_user: $('cfgSmtpUser').value,
    alarm_smtp_password: $('cfgSmtpPassword').value,
    alarm_smtp_to: $('cfgSmtpTo').value,
    alarm_smtp_tls: $('cfgSmtpTls').value,
    clock_slew_enabled: $('cfgSlewEnabled').value,
    clock_slew_max_ppm: $('cfgSlewMaxPpm').value,
    holdover_enabled: $('cfgHoldoverEnabled').value,
    holdover_max_hours: $('cfgHoldoverMaxHours').value,
    tamper_check_enabled: $('cfgTamperEnabled').value,
    tamper_threshold_s: $('cfgTamperThreshold').value,
    display_tz_offset: $('cfgDisplayTz').value,
    display_dst: $('cfgDisplayDst').value,
    ntp_auth_enabled: $('cfgNtpAuthEnabled').value,
    ntp_auth_mode: $('cfgNtpAuthMode').value,
    ntp_auth_keys: $('cfgNtpAuthKeys').value,
    relay_enabled: $('cfgRelayEnabled').value,
    relay_listen_port: $('cfgRelayPort').value,
    relay_target: $('cfgRelayTarget').value,
    relay2_enabled: $('cfgRelay2Enabled').value,
    relay2_listen_port: $('cfgRelay2Port').value,
    relay2_target: $('cfgRelay2Target').value,
    http_tls_enabled: $('cfgTlsEnabled').value,
    http_tls_cert: $('cfgTlsCert').value,
    metrics_enabled: $('cfgMetricsEnabled').value,
    admin_user: $('cfgAdminUser').value,
    admin_password: $('cfgAdminPassword').value,
    session_timeout: $('cfgSessionTimeout').value,
    trusted_ips: $('cfgTrustedIps').value,
    login_max_fail: $('cfgLoginMaxFail').value,
    login_lockout_seconds: $('cfgLoginLockout').value,
    modbus_enabled: $('cfgModbusEnabled').value,
    modbus_port: $('cfgModbusPort').value,
    modbus_unit_id: $('cfgModbusUnitId').value,
    modbus_base_addr: $('cfgModbusBaseAddr').value,
    modbus_max_connections: $('cfgModbusMaxConns').value,
    modbus_max_conn_per_ip: $('cfgModbusMaxConnPerIp').value,
    modbus_rate_limit: $('cfgModbusRateLimit').value,
    modbus_rate_window: $('cfgModbusRateWindow').value,
  });
  collectExtConfig(body);  /* 并入"扩展能力配置"页的动态字段（SNMP/参考源/PTP/Syslog/报表/IPv6 多播） */
  try{  /* 前端异常捕获块 */
    const r = await api('/api/config', {method:'POST', headers:{'Content-Type':'application/x-www-form-urlencoded'}, body: body.toString()});  /* 发起 HTTP 请求 */
    const d = await r.json();
    if(d.ok){  /* 前端条件判断 */
      msg.innerHTML = '<span style="color:var(--color-success)">✓ 已保存' + (d.need_restart ? '，端口/启用开关改动需重启服务生效' : '，已热更新') + '</span>';
      if(d.need_restart){  /* 前端条件判断 */
        msg.innerHTML += ' <a href="#" onclick="doRestart();return false" style="color:var(--color-link);font-weight:600">立即重启</a>';  /* 绑定前端事件 */
      }
    } else {
      msg.innerHTML = '<span style="color:var(--color-danger)">' + (d.error || '保存失败') + '</span>';
    }
  }catch(e){
    msg.innerHTML = '<span style="color:var(--color-danger)">' + esc(String(e)) + '</span>';  /* 带上真因：服务端返回非 JSON 时，原文片段由 api() 附在错误消息里 */
  }
  btn.disabled = false; btn.textContent = '保存配置';
  setTimeout(()=>{ msg.textContent=''; }, 8000);  /* 设置定时器 */
}
async function reloadConfig(){  /* 定义前端函数 */
  const btn = $('reloadCfgBtn'), msg = $('cfgMsg');
  btn.disabled = true; btn.textContent = '加载中…'; msg.textContent = '';
  try{
    const r = await api('/api/reload', {method:'POST'});
    const d = await r.json();
    if(d.ok){
      msg.innerHTML = '<span style="color:var(--color-success)">✓ 已重新加载' + (d.need_restart ? '，部分改动需重启' : '') + '</span>';
      if(d.changed && d.changed.length){
        setTimeout(()=>loadConfig(), 200);  // 刷新表单显示最新值
      }
    } else {
      msg.innerHTML = '<span style="color:var(--color-danger)">' + (d.error || '加载失败') + '</span>';
    }
  }catch(e){
    msg.innerHTML = '<span style="color:var(--color-danger)">' + esc(String(e)) + '</span>';  /* 带上真因：服务端返回非 JSON 时，原文片段由 api() 附在错误消息里 */
  }
  btn.disabled = false; btn.textContent = '重新加载 config.ini';
  setTimeout(()=>{ msg.textContent=''; }, 8000);  /* 设置定时器 */
}
