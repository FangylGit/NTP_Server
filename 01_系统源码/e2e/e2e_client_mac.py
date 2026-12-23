# -*- coding: utf-8 -*-
"""客户端表 MAC 列的前端渲染验证（Node + 最小 DOM 桩，与项目现有做法一致）。

为什么用 Node 桩而不是真浏览器
------------------------------
本项目的门禁一贯用 Node + DOM 桩跑**面板源码真身**（见 test_upstream_editor.py、
test_ext_cfg_tabs.py）。这里同理：抽出 loadDashboard 里渲染客户端表的那段逻辑，
喂真实形状的接口数据，断言：
  1. 有 MAC 时渲染出该 MAC；
  2. 无 MAC 时渲染「—」而不是空白/undefined；
  3. 表格列数与表头一致（加了列就不能忘了改 colspan）。

真实浏览器验证留给现场（本机无法让 ARP 表里的对端真的发 NTP 请求）。
"""
import os
import re
import subprocess
import sys
import tempfile

CODE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(CODE_DIR, "tools"))

from node_locator import find_node  # noqa: E402

NODE = find_node(required=False)
if not NODE:
    print("[跳过] 未找到 Node，无法运行前端渲染验证")
    sys.exit(0)

HARNESS = r"""
/* ---------- 最小 DOM 桩 ---------- */
function esc(s){
  return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;')
                  .replace(/>/g,'&gt;').replace(/"/g,'&quot;').replace(/'/g,'&#39;');
}
const _els = {};
function makeEl(id){
  const o = {
    id:id, _html:'', textContent:'', style:{}, value:'',
    classList:{ _s:new Set(), add(c){this._s.add(c);}, remove(c){this._s.delete(c);},
                contains(c){return this._s.has(c);} },
    set innerHTML(v){ this._html = v; }, get innerHTML(){ return this._html; },
    setAttribute(){}, getAttribute(){ return null; }, addEventListener(){},
    appendChild(){}, remove(){}, querySelectorAll(){ return []; }, querySelector(){ return null; },
    getBoundingClientRect(){ return {left:0,top:0,width:0,height:0}; }
  };
  return o;
}
function $(id){ if(!_els[id]){ _els[id] = makeEl(id); } return _els[id]; }
const document = { activeElement:null, body:{appendChild(){}}, createElement:()=>makeEl('tmp') };
const window = { addEventListener(){} };
const localStorage = { _v:{}, getItem(k){ return this._v[k] ?? null; }, setItem(k,v){ this._v[k]=v; } };
function requestAnimationFrame(fn){ fn(); }
function setInterval(){ return 0; }
function setTimeout(){ return 0; }
function clearInterval(){}
function alert(){}

/* 渲染函数（从面板源码真身抽出） */
%s

/* ---------- 用例 ---------- */
let fail = 0;
function ck(cond, msg){ console.log((cond ? '[OK]   ' : '[FAIL] ') + msg); if(!cond){ fail++; } }

/* 1. 有 MAC → 渲染出该 MAC */
renderClientRows([
  { ip:'192.168.1.10', mac:'3C:7C:3F:1A:2B:3C', count:5, first_seen:1, prev_seen:2, last_seen:3, online:true }
]);
let html = $('clientRows').innerHTML;
ck(html.indexOf('3C:7C:3F:1A:2B:3C') > -1, '有 MAC 时渲染出 MAC 地址');

/* 2. 无 MAC → 渲染「—」，且绝不出现 undefined/null 字样 */
renderClientRows([
  { ip:'192.168.1.11', mac:'', count:2, first_seen:1, prev_seen:2, last_seen:3, online:false }
]);
html = $('clientRows').innerHTML;
ck(html.indexOf('—') > -1, '无 MAC 时渲染出「—」');
ck(html.indexOf('undefined') === -1 && html.indexOf('null') === -1,
   '无 MAC 时不得渲染 undefined / null');

/* 3. mac 字段整体缺失（旧接口）也不能炸 */
renderClientRows([
  { ip:'192.168.1.12', count:1, first_seen:1, prev_seen:2, last_seen:3, online:true }
]);
html = $('clientRows').innerHTML;
ck(html.indexOf('undefined') === -1 && html.indexOf('—') > -1,
   'mac 字段缺失时按「—」处理且不报错');

/* 4. 空列表 → colspan 必须是 7（表头 7 列） */
renderClientRows([]);
html = $('clientRows').innerHTML;
ck(html.indexOf('colspan="7"') > -1, '空列表的 colspan 与表头列数一致（7）');

/* 5. MAC 必须经过 esc 转义（防止注入） */
renderClientRows([
  { ip:'1.1.1.1', mac:'"><img src=x onerror=alert(1)>', count:1, first_seen:1, prev_seen:2, last_seen:3, online:true }
]);
html = $('clientRows').innerHTML;
ck(html.indexOf('<img src=x') === -1, 'MAC 内容经过转义（不可注入 HTML）');

/* 6. MAC 来源标注：自报 / ARP 邻居表，两种来源都要有 title 说明 */
renderClientRows([
  { ip:'192.168.1.10', mac:'3C:7C:3F:1A:2B:3C', mac_source:'reported',
    count:5, first_seen:1, prev_seen:2, last_seen:3, online:true },
  { ip:'192.168.1.11', mac:'AA:BB:CC:DD:EE:FF', mac_source:'arp',
    count:2, first_seen:1, prev_seen:2, last_seen:3, online:true }
]);
html = $('clientRows').innerHTML;
ck(html.indexOf('客户端心跳自报') > -1, '自报来源有文字说明');
ck(html.indexOf('ARP') > -1, 'ARP 来源有文字说明');

console.log(fail === 0 ? '\n前端渲染验证全部通过' : ('\n存在 ' + fail + ' 项失败'));
process.exit(fail === 0 ? 0 : 1);
"""


def main():
    from frontend_parts import read_page
    src = read_page("dashboard.html")

    # 从面板源码真身抽出客户端表渲染逻辑（loadDashboard 里的那一段）
    start = src.find("const cr = $('clientRows');")
    assert start > 0, "未在面板源码中找到客户端表渲染逻辑"
    # 渲染逻辑结束于「// 新客户端接入 → 事件流」注释之前
    end = src.find("// 新客户端接入 → 事件流", start)
    assert end > start, "未找到客户端表渲染逻辑的结束位置"
    block = src[start:end]

    # 抽出成独立函数 renderClientRows(list)，便于在 Node 里反复调用
    block = block.replace("const cr = $('clientRows');", "")
    block = re.sub(r"\n\s*// IP 筛选下拉[\s\S]*$", "", block)
    # 包成函数：把 clients 参数化
    fn = ("function renderClientRows(clients){\n"
          "  const cr = $('clientRows');\n"
          + block +
          "\n}\n")

    # fmtTime 是被测代码依赖的时间格式化函数
    fmt = ""
    m = re.search(r"function fmtTime\([^)]*\)\s*\{[\s\S]*?\n\}", src)
    if m:
        fmt = m.group(0) + "\n"
    else:
        fmt = "function fmtTime(ts){ return ts ? String(ts) : '—'; }\n"

    with tempfile.TemporaryDirectory() as d:
        js = os.path.join(d, "probe.js")
        with open(js, "w", encoding="utf-8") as f:
            f.write(fmt + fn + HARNESS % fn)
        r = subprocess.run([NODE, js], capture_output=True, text=True,
                           encoding="utf-8", errors="replace")
        print((r.stdout or "").strip())
        if r.returncode != 0:
            print("---- stderr ----")
            print((r.stderr or "").strip()[:3000])
        return r.returncode


if __name__ == "__main__":
    sys.exit(main())
