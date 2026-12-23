# -*- coding: utf-8 -*-
"""图形化拓扑前端逻辑的端到端校验（Node 侧）。

背景：面板 JS 内嵌在 Python 字符串里，`py_compile` 与 `node --check` 只能保证语法正确，
      无法验证「节点是否按状态上色」「连线路径是否是有效且有限的坐标」这类真实缺陷——
      例如把 NTP 时间戳算错方向曾导致响应包里出现负数值，页面直接画不出来。

做法：
1. 从 01_系统源码/frontend/dashboard.html 的主 script 块中按大括号配对精确抽取待测函数；
2. 用最小 DOM 桩（$ / innerHTML / classList / getBoundingClientRect / SVG）在 Node 里执行；
3. 断言：三层节点数量与状态正确、连线 path 的 d 属性全部为有限数字、颜色随状态切换。
"""
import os
import re
import subprocess
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
# 前端源文件（P2 起面板 HTML 已从 ntp_server.py 抽离为独立真实文件）。
# 注意：这里过去读的是 01_系统源码/ntp_server.py，抽离后 ntp_server.py 里已没有 <script> 块，
# 继续读它会得到空脚本、Node 侧全部报"函数未定义"。改动前端源位置时此处必须同步。
SRC = os.path.join(ROOT, "01_系统源码", "frontend", "dashboard.html")
# node 定位走单一实现（原先此处硬编码带版本号的路径，node 一升级即失效）
sys.path.insert(0, os.path.join(ROOT, "01_系统源码", "tools"))
from node_locator import find_node  # noqa: E402

NODE = find_node(required=True)
# 生成的校验脚本落到 build/ 下（纯临时目录），不污染 01_系统源码/
OUT = os.path.join(ROOT, "build", "_e2e_topo", "_topo_graph_check.js")

# 需要抽取的前端函数：拓扑图形渲染与连线绘制链路
WANTED = [
    "esc", "fmtAgo",
    "topoUpState", "topoBadge", "topoSelfState",
    "renderTopoGraph", "topoFlattenDownstream", "scheduleDrawTopoLinks", "drawTopoLinks",
    "topoUpStateFromNode", "topoLinkPath",
    "handleTopoResize", "bindTopoCtxMenu",
    # 注：原列表里的 bindTopoNotes 已在 v1.2.12 随"客户端备注输入框"一并删除
    # （备注改为在「客户端管理 → 纯授时设备」里编辑）。此处若仍留着它，
    # extract_functions 会直接抛"未找到函数定义"，整个 E2E 变成永远失败 ——
    # 这正是它此前长期失效的原因。
    "setTopoView", "initTopoView",
]

# Node 侧最小 DOM 桩：只实现被测函数真正用到的接口
HARNESS = r"""
/* ---------- 最小 DOM 桩 ---------- */
/* 真实 esc() 依赖浏览器把 textContent 转成 innerHTML 时自动做实体转义，
   桩环境没有这层转换，这里给出等价的最小实现，否则所有 esc() 结果为空串。 */
function esc(s){
  return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;')
                  .replace(/>/g,'&gt;').replace(/"/g,'&quot;').replace(/'/g,'&#39;');
}
/* 设计令牌读取桩：真实实现是
     const TOKEN = n => getComputedStyle(document.documentElement).getPropertyValue(n).trim();
   桩环境没有 getComputedStyle，而 TOPO_LINK_COLOR 在**模块顶层**就用它取色 ——
   桩里漏掉它，脚本会在第一行就抛 ReferenceError，整个 E2E 永远失败。
   （本函数是 v1.4.x 引入设计令牌体系时加的，harness 当时未同步。） */
function TOKEN(n){
  return ({ '--color-success-mark':'#16a34a', '--color-warning-mark':'#d97706',
            '--color-danger-mark':'#dc2626', '--color-border':'#d1d5db' })[n] || '#888888';
}
const _els = {};
function makeEl(id){
  return {
    id: id, _html: '', _attrs: {}, textContent: '', style: {}, dataset: {},
    _cls: new Set(),
    classList: {
      add(c){ this._o._cls.add(c); }, remove(c){ this._o._cls.delete(c); },
      contains(c){ return this._o._cls.has(c); },
      toggle(c, v){ if(v){ this._o._cls.add(c); } else { this._o._cls.delete(c); } }
    },
    set innerHTML(v){ this._html = v; }, get innerHTML(){ return this._html; },
    setAttribute(k, v){ this._attrs[k] = v; }, getAttribute(k){ return this._attrs[k]; },
    addEventListener(){}, appendChild(){}, remove(){},
    querySelectorAll(sel){ return (global.__q && global.__q[sel]) || []; },
    querySelector(sel){ const a = this.querySelectorAll(sel); return a.length ? a[0] : null; },
    getBoundingClientRect(){ return this._rect || {left:0, top:0, width:0, height:0}; }
  };
}
function $(id){
  if(!_els[id]){ const e = makeEl(id); e.classList._o = e; _els[id] = e; }
  return _els[id];
}
const document = { activeElement: null, body: { appendChild(){} }, createElement: () => makeEl('tmp') };
const window = { addEventListener(){}, ResizeObserver: null };
const localStorage = { _v:{}, getItem(k){ return this._v[k] ?? null; }, setItem(k,v){ this._v[k]=v; } };
function requestAnimationFrame(fn){ fn(); }   // 同步执行，便于断言
function setInterval(){ return 0; }
function alert(){}
/* ---------- 构造测试数据与几何布局 ---------- */
const NOW = Date.now()/1000;
const data = {
  upstreams: [
    { host:'ntp.aliyun.com', ok:true, selected:true, stratum:2, delay_ms:42.1, offset_ms:348.2,
      last_seen: NOW-120, resolved_ip:'203.107.6.88', ok_count:4, total_count:4, over_accept:false },
    { host:'time.windows.com', ok:true, selected:false, stratum:3, delay_ms:60.0, offset_ms:2200.0,
      last_seen: NOW-60, resolved_ip:'20.101.57.9', ok_count:3, total_count:4, over_accept:true },
    { host:'bad.ntp.invalid', ok:false, selected:false, stratum:null, delay_ms:null, offset_ms:null,
      last_seen: 0, resolved_ip:null, ok_count:0, total_count:4, over_accept:false,
      reason:'dns_fail', reason_text:'域名解析失败' }
  ],
  self: { ip:'192.168.3.7', ntp_listen:'0.0.0.0:123', http_port:18080,
          running:true, uptime:120, role:'synced' },
  clients: [
    { ip:'192.168.3.71', online:true,  count:41, last_seen: NOW-360, note:'1 号 PLC' },
    { ip:'192.168.3.72', online:true,  count:12, last_seen: NOW-30,  note:'' },
    { ip:'192.168.3.90', online:false, count:3,  last_seen: NOW-99999, note:'已停用' }
  ],
  client_timeout: 1200
};

let fail = 0;
function ck(cond, msg){ console.log((cond ? '[OK]   ' : '[FAIL] ') + msg); if(!cond){ fail++; } }

/* ---------- 1. 渲染节点 ---------- */
renderTopoGraph(data);
const upHtml = $('topoUpNodes').innerHTML;
const selfHtml = $('topoSelfNodes').innerHTML;
const cliHtml = $('topoCliNodes').innerHTML;

ck((upHtml.match(/class="node node-up st-/g) || []).length === 3, '上游渲染出 3 个节点');
ck(upHtml.indexOf('st-ok')   > -1 && upHtml.indexOf('ntp.aliyun.com') > -1, '正常上游 → st-ok');
ck(upHtml.indexOf('st-warn') > -1 && upHtml.indexOf('偏差超阈值')      > -1, '偏差超阈值上游 → st-warn');
ck(upHtml.indexOf('st-err')  > -1 && upHtml.indexOf('域名解析失败')    > -1, '解析失败上游 → st-err（显示真实原因而非"未响应"）');
ck(upHtml.indexOf('203.107.6.88') > -1, '展示解析到的 IP');
ck(upHtml.indexOf('有效 <i>4/4</i> 包') > -1, '展示有效采样包数（4/4）');
ck(selfHtml.indexOf('node-self') > -1 && selfHtml.indexOf('running') > -1, '本机节点带 running 脉冲类');
ck(selfHtml.indexOf('192.168.3.7') > -1 && selfHtml.indexOf('已与上游同步') > -1, '本机节点显示 IP 与角色');
ck((cliHtml.match(/class="node node-cli st-/g) || []).length === 3, '渲染出 3 个客户端节点');
ck(cliHtml.indexOf('st-off') > -1, '离线客户端 → st-off');
/* 备注展示形态（v1.2.12 起变更）：
   本页原有一个"备注输入框"，2 秒轮询重建 DOM 会把它判成失焦并打断输入，
   故 v1.2.12 把备注编辑整体移到「客户端管理 → 纯授时设备」，本页只做**只读展示**。
   下面两条同时锁住"展示"与"不再出现可编辑控件"两件事 —— 后者才是关键：
   若将来有人把输入框加回这个每 2 秒重绘的 DOM 里，输入会被反复打断，
   而那种缺陷在浏览器里只是"打字打不进去"，不会报错，必须靠断言拦住。 */
ck(cliHtml.indexOf('<div class="node-sub">1 号 PLC</div>') > -1, '备注以只读文本展示在客户端节点');
ck(cliHtml.indexOf('topo-note-input') === -1, '本页不再有任何备注输入框（编辑已移到客户端管理页）');

/* ---------- 2. 绘制连线（伪造各节点几何位置）---------- */
function el(cls, left, top, w, h){
  const e = makeEl(cls); e.classList._o = e; cls.split(' ').forEach(c => e._cls.add(c));
  e._rect = { left, top, width: w, height: h };
  return e;
}
// 画布：宽 900，高 600（原点 0,0）
$('topoLinks')._rect = { left:0, top:0, width:900, height:600 };
const upEls = [ el('node node-up st-ok',   60, 40, 220, 70),
                el('node node-up st-warn', 340, 40, 220, 70),
                el('node node-up st-err',  620, 40, 220, 70) ];
const selfEl = el('node node-self st-ok running', 300, 220, 300, 90);
const cliEls = [ el('node node-cli st-ok',  60, 460, 200, 70),
                 el('node node-cli st-ok',  340, 460, 200, 70),
                 el('node node-cli st-off', 620, 460, 200, 70) ];
global.__q = { '.node-self': [selfEl], '.node-up': upEls, '.node-cli': cliEls };
_topView = 'graph';
drawTopoLinks();
const svg = $('topoLinks').innerHTML;

ck((svg.match(/<path /g) || []).length === 6, '绘制出 6 条连线（3 上游 + 3 客户端）');
ck((svg.match(/<circle /g) || []).length === 12, '每条连线两端各一个锚点圆（共 12 个）');
ck(svg.indexOf('lk-ok') > -1 && svg.indexOf('lk-warn') > -1 && svg.indexOf('lk-err') > -1, '连线颜色随上游状态区分');
ck(svg.indexOf('lk-off') > -1, '离线客户端使用 lk-off 样式');
ck(svg.indexOf('flow') > -1, '正常链路叠加流动动画类');

// 关键：所有坐标必须是有限数字，出现 NaN 会让整条线画不出来
const bad = svg.match(/NaN|Infinity|undefined/g);
ck(!bad, '连线坐标无 NaN / Infinity / undefined' + (bad ? '：' + bad.join(',') : ''));
// 每条 path 必须是 M...C... 的合法贝塞尔，且含 8 个坐标值
const ds = svg.match(/ d="([^"]+)"/g) || [];
let dOk = true;
for(const d of ds){
  const nums = d.match(/-?\d+(\.\d+)?/g);
  if(!d.startsWith(' d="M') || d.indexOf('C') === -1 || !nums || nums.length !== 8){ dOk = false; }
}
ck(ds.length === 6 && dOk, '每条 path 均为合法的 M…C… 六点贝塞尔曲线');
// 上游连线终点必须落在本机节点顶边中点（170,220 → 450,220）
ck(svg.indexOf('450.0 220.0') > -1, '上游连线汇入本机顶边中点 (450,220)');
// 本机底边中点 (450,310) 应为客户端连线的起点
ck(svg.indexOf('M450.0 310.0') > -1, '客户端连线自本机底边中点 (450,310) 发散');

/* ---------- 3. 不可见 / 列表视图下的保护 ---------- */
$('topoLinks')._rect = { left:0, top:0, width:0, height:0 };   // 模拟 display:none
$('topoLinks').innerHTML = '';
drawTopoLinks();
ck($('topoLinks').innerHTML === '', '画布不可见（尺寸为 0）时不绘制连线');
$('topoLinks')._rect = { left:0, top:0, width:900, height:600 };
_topView = 'list';
drawTopoLinks();
ck($('topoLinks').innerHTML === '', '列表视图下不绘制连线');
_topView = 'graph';

/* ---------- 4. 视图切换与持久化 ---------- */
setTopoView('list');
ck($('topoGraphView').style.display === 'none' && $('topoListView').style.display === '',
   '切换列表视图：图形隐藏、列表显示');
ck(localStorage.getItem('ntpTopoView') === 'list', '视图选择写入 localStorage');
setTopoView('graph');
ck($('topoGraphView').style.display === '' && $('topoListView').style.display === 'none',
   '切回图形视图：列表隐藏、图形显示');

console.log(fail === 0 ? '\n拓扑图形前端校验全部通过' : ('\n存在 ' + fail + ' 项失败'));
process.exit(fail === 0 ? 0 : 1);
"""


def extract_functions(src, names):
    """按函数名抽取顶层函数源码（用大括号配对定位结束位置，避开字符串内的大括号）。"""
    out = []
    for name in names:
        m = re.search(r"^function %s\(" % re.escape(name), src, re.M)
        if not m:
            # 也可能是 `let name = function` 之外的形态，这里只处理 function 声明
            raise RuntimeError("未找到函数定义：%s" % name)
        i = m.start()
        depth = 0
        j = src.index("{", i)
        k = j
        while k < len(src):
            c = src[k]
            if c == "{":
                depth += 1
            elif c == "}":
                depth -= 1
                if depth == 0:
                    break
            k += 1
        out.append(src[i:k + 1])
    return out


def main():
    with open(SRC, "r", encoding="utf-8") as f:
        src = f.read()
    blocks = re.findall(r"<script>(.*?)</script>", src, re.S)
    main_js = max(blocks, key=len)  # 主面板脚本最长
    funcs = extract_functions(main_js, WANTED)

    # 抽取常量 TOPO_LINK_COLOR（连线颜色表）与视图变量声明
    const_m = re.search(r"const TOPO_LINK_COLOR = \{[^}]*\};", main_js)
    if not const_m:
        raise RuntimeError("未找到 TOPO_LINK_COLOR 常量")
    consts = [const_m.group(0)]

    # _topoView 在源码里是 let，Node 侧统一改为 var 以便同名赋值
    vars_decl = ["var _topView = 'graph';"]
    # 把 JS 里对 _topoView 的引用映射到 Node 侧的 _topView（避免 let 重复声明冲突）
    # 拼接顺序至关重要：**被测代码必须整体排在 HARNESS 之后**（只拼一次）。
    # TOPO_LINK_COLOR 在模块顶层就调用 TOKEN() 取色，若把 HARNESS（桩）放在它前面，
    # Node 会因 const 的暂时性死区报 "Cannot access 'TOKEN' before initialization"；
    # 反过来把 HARNESS 放最后，被测代码执行时桩已全部就位，才与浏览器一致。
    body = "\n\n".join(funcs + consts + vars_decl) + "\n\n" + HARNESS
    body = body.replace("_topoView", "_topView")

    # build/ 是可随时清空的纯临时目录，这里自建输出目录，避免目录被清后脚本跑不起来
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    with open(OUT, "w", encoding="utf-8") as f:
        f.write(body)  # body 已含 HARNESS，此处不再重复追加

    r = subprocess.run([NODE, OUT], capture_output=True, text=True, encoding="utf-8")
    print((r.stdout or "").strip())
    if r.returncode != 0:
        print("---- stderr ----")
        print((r.stderr or "").strip()[:3000])
    return r.returncode


if __name__ == "__main__":
    sys.exit(main())
