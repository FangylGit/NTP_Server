# -*- coding: utf-8 -*-
"""用 Node 对「上游 NTP 服务器：每行一个时钟源」做真实行为验证（pytest 驱动）。

背景
----
系统配置里的上游服务器原本是**一个**逗号分隔输入框（v1.6.4 起改为动态行）：
现场要加/减一个源必须手工重打整串，改错一个字符就整份配置不生效，且无法逐条
看清配了哪几个源。改为「每行一个 + 可增删 + 常用源一键追加」后，保存侧仍拼成
逗号分隔单值写回 config.ini（存储契约与后端零改动）。

这一层是纯前端运行时行为，pytest 覆盖不到，而它藏着三类静默失效：
  ① 行没渲染出来 / 删光后不再补行 —— 界面上无处可填，只能改 ini；
  ② 收集时把空行也拼进去 —— 写回 config.ini 变成 "a,,b"，同步时被当成非法项；
  ③ 增行/预设按钮没绑上 —— 能显示但加不了源，现场又只能回去改 ini。

本测试把面板源码里真实的 addUpstreamRow / renderUpstreamList /
collectUpstreamList / initUpstreamEditor 切出来在 Node 里跑（最小 DOM 桩），
断言上述行为，并顺带断言 saveConfig 仍把 upstream_servers 接到收集函数上
（防止有人改回已删除的旧控件 id —— 那样界面能看、保存却恒为空）。

Node 缺失时跳过：与 check_js.py / test_ext_cfg_tabs.py 立场一致。
"""
import json
import os
import subprocess
import sys
import tempfile

import pytest

CODE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # 01_系统源码/
sys.path.insert(0, os.path.join(CODE_DIR, "tools"))  # tools 加入导入路径

# node 定位走单一实现 tools/node_locator.py（原先硬编码带版本号的路径，
# 托管 node 一升级即静默 skip —— 门禁坏掉却不留痕迹，详见 node_locator 模块文档）
from node_locator import find_node, skip_reason  # noqa: E402

NODE = find_node(required=False)
_NODE_SKIP_REASON = skip_reason(required=False)

FUNCS = ("addUpstreamRow", "renderUpstreamList", "collectUpstreamList", "takeEmptyRow",
         "initUpstreamEditor")
CONST = "const UPSTREAM_PRESET_GROUP"


def _panel_src():
    """取展开分部后的完整面板源码（与交付产物同源）。"""
    from frontend_parts import read_page
    return read_page("dashboard.html")


def _extract(src, sig):
    """切出以 sig 开头、到列 0 的 } 结束的顶层定义文本。"""
    j = src.find(sig)
    assert j >= 0, "未在面板源码中找到 %r" % sig
    k = src.index("\n}\n", j)
    return src[j:k + 3]


HARNESS = r"""
// 由 tests/test_upstream_editor.py 生成的临时探针；被测代码取自面板源码真身。
// 最小 DOM 桩：只需要 createElement / appendChild / remove / querySelectorAll('input')
// 与 addEventListener（事件不派发，测试直接调用捕获到的处理函数）。
function El(tag){
  this.tagName = tag; this.className = ''; this.style = { cssText: '' };
  this.children = []; this.value = ''; this.textContent = '';
  this.focus = function(){ this.focused = true; };  /* 焦点在 Node 桩里无意义，只记录 */
  this.listeners = {};
  this.appendChild = function(c){ this.children.push(c); c.parent = this; return c; };
  this.remove = function(){
    if(this.parent){
      var i = this.parent.children.indexOf(this);
      if(i >= 0) this.parent.children.splice(i, 1);
      this.parent = null;
    }
  };
  this.addEventListener = function(ev, fn){ (this.listeners[ev] = this.listeners[ev] || []).push(fn); };
  this.querySelectorAll = function(sel){
    var out = [];
    (function walk(node){
      node.children.forEach(function(c){
        if(sel === 'input' && c.tagName === 'input') out.push(c);
        walk(c);
      });
    })(this);
    return out;
  };
  this.querySelector = function(sel){ return this.querySelectorAll(sel)[0] || null; };
  // 真实 DOM 里 innerHTML='' 会清空所有子节点；桩必须同语义，
  // 否则 renderUpstreamList 的"先清空再重建"看起来生效、实际是追加。
  var _html = '';
  Object.defineProperty(this, 'innerHTML', {
    get: function(){ return _html; },
    set: function(v){
      _html = v;
      if(v === ''){ this.children = []; }
    }
  });
}
globalThis.document = { createElement: function(tag){ return new El(tag); } };

var list = new El('div');
var addBtn = new El('button');
var preset = new El('select');
var groupBtn = new El('button');
var registry = { cfgUpstreamList: list, cfgUpstreamAdd: addBtn,
                 cfgUpstreamPreset: preset, cfgUpstreamPresetGroup: groupBtn };
globalThis.$ = function(id){
  if(!(id in registry)) throw new Error('意外取件: ' + id);
  return registry[id];
};

%s

function values(){ return list.querySelectorAll('input').map(function(i){ return i.value; }); }
function fire(el, ev, arg){ (el.listeners[ev] || []).forEach(function(fn){ fn(arg); }); }

var out = {};
initUpstreamEditor();
out.bound = [addBtn.listeners.click ? 1 : 0, preset.listeners.change ? 1 : 0,
             groupBtn.listeners.click ? 1 : 0].join('');

// ① 回填：逗号串 → 每行一个（去空格）
renderUpstreamList('ntp.aliyun.com, ntp.tencent.com ,192.168.1.10:123');
out.rendered = values();
out.collected = collectUpstreamList($('cfgUpstreamList'));

// ② 空配置 → 仍留一行可填
renderUpstreamList('');
out.emptyRows = values();
out.emptyCollect = collectUpstreamList($('cfgUpstreamList'));

// ③ 增行 / 删行；删到空必须自动补一行
renderUpstreamList('a');
addUpstreamRow('b');
out.afterAdd = values();
function delFirstRow(){ list.children[0].children[1].listeners.click[0](); }  /* 每行第二个子节点=删除按钮 */
delFirstRow();
out.afterDel = values();
delFirstRow();                            // 再删 → 应补空行
out.afterDelAll = values();

// ④ 空行与纯空格行在收集时被忽略（否则 config.ini 会出现 "a,,b"）
renderUpstreamList('a');
addUpstreamRow('   ');
addUpstreamRow('b');
out.blankIgnored = collectUpstreamList($('cfgUpstreamList'));

// ⑤ 常用源下拉：追加一行并复位（同一源可再次选取）
// 注意 e.target 必须传真实 select 元素：浏览器里 e.target 就是它本身，
// 处理函数复位的是 e.target.value，传个替身对象测不出复位是否真的生效。
renderUpstreamList('');
preset.value = 'ntp1.aliyun.com';
fire(preset, 'change', { target: preset });
out.afterPreset = values();
out.presetReset = preset.value;

// ⑥ 推荐组合：一键追加三个源；重复点击不产生重复项
renderUpstreamList('');
groupBtn.listeners.click[0]();
var once = values();
groupBtn.listeners.click[0]();
out.presetGroupOnce = once;
out.presetGroupTwice = values();
out.sameAfterTwice = JSON.stringify(once) === JSON.stringify(values());
console.log(JSON.stringify(out));
"""


def _run_node(src):
    if not NODE:
        pytest.skip(_NODE_SKIP_REASON)
    blocks = [_extract(src, "const UPSTREAM_PRESET_GROUP")]
    blocks += [_extract(src, "function %s(" % name) for name in FUNCS]
    with tempfile.TemporaryDirectory() as d:
        js = os.path.join(d, "probe.js")
        with open(js, "w", encoding="utf-8") as f:
            f.write(HARNESS % "\n\n".join(blocks))
        proc = subprocess.run([NODE, js], capture_output=True, text=True,
                              timeout=60, encoding="utf-8")
        assert proc.returncode == 0, "Node 探针执行失败：%s" % (proc.stderr or "")[:800]
    return json.loads(proc.stdout.strip().splitlines()[-1])


def test_upstream_rows_render_add_remove_and_collect():
    """每行一个源：回填拆分、增删行、空行忽略，全部按预期。"""
    out = _run_node(_panel_src())

    assert out["bound"] == "111", "增行按钮/常用源下拉/推荐组合按钮未绑定事件：%s" % out["bound"]
    # ① 回填：逗号串拆成多行并去空格（config.ini 里的空格分隔是老格式，必须容忍）
    assert out["rendered"] == ["ntp.aliyun.com", "ntp.tencent.com", "192.168.1.10:123"], \
        "回填未按逗号拆行：%r" % out["rendered"]
    assert out["collected"] == "ntp.aliyun.com, ntp.tencent.com, 192.168.1.10:123", \
        "收集结果与配置不一致：%r" % out["collected"]
    # ② 空配置也要留一行，否则界面上无处可填（只能改 ini）
    assert out["emptyRows"] == [""], "空配置未保留可填行：%r" % out["emptyRows"]
    assert out["emptyCollect"] == "", "空配置收集结果应为空串：%r" % out["emptyCollect"]
    # ③ 增行 / 删行 / 删光自动补行
    assert out["afterAdd"] == ["a", "b"], "增行失败：%r" % out["afterAdd"]
    assert out["afterDel"] == ["b"], "删行失败：%r" % out["afterDel"]
    assert out["afterDelAll"] == [""], "删光后未补空行：%r" % out["afterDelAll"]
    # ④ 空行/纯空格行不得进 config.ini（"a,,b" 会被同步逻辑当成非法项）
    assert out["blankIgnored"] == "a, b", "空行未被忽略：%r" % out["blankIgnored"]
    # ⑤ 常用源下拉：追加一行并复位
    assert out["afterPreset"] == ["ntp1.aliyun.com"], "常用源未追加为新行：%r" % out["afterPreset"]
    assert out["presetReset"] == "", "常用源下拉未复位（同一源无法再次选取）"
    # ⑥ 推荐组合：一次补齐三个源，重复点击不产生重复项
    assert len(out["presetGroupOnce"]) == 3 and all(out["presetGroupOnce"]), \
        "推荐组合未补齐多源：%r" % out["presetGroupOnce"]
    assert out["sameAfterTwice"], "推荐组合重复点击产生了重复行：%r" % out["presetGroupTwice"]


def test_save_config_still_wires_upstream_to_collector():
    """saveConfig 必须把 upstream_servers 接到收集函数（防改回已删除的旧控件 id）。"""
    src = _panel_src()
    assert "upstream_servers: collectUpstreamList($('cfgUpstreamList'))" in src, \
        "saveConfig 未把 upstream_servers 接到动态行收集函数（保存会恒为空或直接报错）"
    assert "id=\"cfgUpstream\"" not in src, \
        "旧的单输入框 id=cfgUpstream 仍残留在页面里（会与动态行形成两处取值来源）"
    assert "$('cfgUpstream').value" not in src, \
        "仍有代码引用已删除的 cfgUpstream 控件"
