# -*- coding: utf-8 -*-
"""用 Node 对扩展能力配置的动态分组页签做真实行为验证（pytest 驱动）。

背景
----
扩展能力配置（v1.6.1 起）按「系统配置二级页签」的同一逻辑渲染：后端 schema 的
每个分组（SNMP / Stratum-1 参考源 / PTP / Syslog / 报表推送 / 双机冗余 / IPv6
多播 / 访问控制 / 中继超时 / HTTPS 证书）各生成一枚子页签 + 独立分组容器，
点选切换、默认显示第一组。

这一层 pytest 覆盖不到（纯前端运行时行为），而它藏着两类静默失效：
  ① 分组容器/页签没生成或全部不可见 —— 界面上"看不到任何配置项"；
  ② 控件 id 断了（extCfg_<key> 与 collectExtConfig 的约定不一致）——
     "界面上能改、保存后不生效"，历史上有过整组丢配置的事故类型。

本测试把面板源码里真实的 renderExtConfig 切出来在 Node 里跑，断言：
  - 每个分组一枚页签（data-ext 序号），第一组默认 active；
  - 每个分组一个 extGrp-<i> 容器，只有第一组 active；
  - 全部控件 id = extCfg_<key>，类型正确（bool→下拉、secret→密码框、
    int/float→数字框、枚举→带 options 的下拉、restart 标记渲染）；
  - extCfgFields 收集齐全部字段（保存链路的数据源）；
  - 空清单时显式降级为"无扩展配置项"，而不是渲染出空壳页签。

Node 缺失时跳过：与 check_js.py / test_frontend_api_facade 立场一致。
"""
import json
import os
import subprocess
import sys
import tempfile

import pytest

CODE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # 01_系统源码/
sys.path.insert(0, os.path.join(CODE_DIR, "tools"))  # tools 加入导入路径

# node 定位走单一实现 tools/node_locator.py。
# 原先这里硬编码带版本号的绝对路径，托管 node 一升级该目录消失 → 用例被静默 skip，
# 门禁坏掉却不留痕迹（详见 node_locator 模块文档）。
from node_locator import find_node, skip_reason  # noqa: E402

NODE = find_node(required=False)
_NODE_SKIP_REASON = skip_reason(required=False)

RENDER_SIG = "function renderExtConfig(groups){"


def _panel_src():
    """取展开分部后的完整面板源码（与构建产物同源）。"""
    from frontend_parts import read_page
    return read_page("dashboard.html")


def _extract_render(src):
    """从面板源码里切出 renderExtConfig 的完整源码文本。"""
    j = src.find(RENDER_SIG)
    assert j >= 0, "未在面板源码中找到 %r" % RENDER_SIG
    k = src.index("\n}\n", j)  # 函数以列 0 的 } 结束
    return src[j:k + 3]


HARNESS = r"""
// 由 tests/test_ext_cfg_tabs.py 生成的临时探针；被测代码取自面板源码真身。
// 最小 DOM 桩：renderExtConfig 只需要 $('cfgExtBody') 的 innerHTML/textContent
// 与 querySelectorAll（点击绑定在桩里返回空数组跳过；切换逻辑与 cfg-subtab 同型，
// 结构断言由 Python 侧对生成的 HTML 完成）。
var box = {
  html: '', text: '',
  querySelectorAll: function(){ return []; }
};
Object.defineProperty(box, 'innerHTML', {
  set: function(v){ this.html = v; }, get: function(){ return this.html; }
});
Object.defineProperty(box, 'textContent', {
  set: function(v){ this.text = v; this.html = ''; }, get: function(){ return this.text; }
});
globalThis.$ = function(id){ if(id !== 'cfgExtBody'){ throw new Error('意外取件: ' + id); } return box; };
// renderExtConfig 的同文件依赖：动态控件 id 规则（与 collectExtConfig 约定一致）
globalThis.extInputId = function(key){ return 'extCfg_' + key; };
// 与面板 esc() 同语义：HTML 转义
globalThis.esc = function(s){ return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;'); };
globalThis.extCfgFields = [];

%s

var groups = [
  { title: 'G1 <斜体>', fields: [
      { key: 'k_bool', label: 'L1', hint: 'h1', type: 'bool', restart: true },
      { key: 'k_secret', label: 'L2', secret: true },
      { key: 'k_int', label: 'L3', type: 'int' },
  ]},
  { title: 'G2', fields: [
      { key: 'k_enum', label: 'L4', options: ['a', 'b'] },
      { key: 'k_float', label: 'L5', type: 'float' },
  ]},
];

var out = { fields: null, html: null, emptyText: null };
renderExtConfig(groups);
out.fields = globalThis.extCfgFields.map(function(f){ return f.key; });
out.html = box.html;
renderExtConfig([]);            // 空清单：必须显式降级
out.emptyText = box.text;
renderExtConfig(null);          // null 清单：同上
out.nullText = box.text;
console.log(JSON.stringify(out));
"""


def _run_node(render_src):
    if not NODE:
        pytest.skip(_NODE_SKIP_REASON)
    with tempfile.TemporaryDirectory() as d:
        js = os.path.join(d, "probe.js")
        with open(js, "w", encoding="utf-8") as f:
            f.write(HARNESS % render_src)
        proc = subprocess.run([NODE, js], capture_output=True, text=True,
                              timeout=60, encoding="utf-8")
        assert proc.returncode == 0, "Node 探针执行失败：%s" % (proc.stderr or "")[:800]
    return json.loads(proc.stdout.strip().splitlines()[-1])


def test_ext_group_tabs_structure():
    """分组页签/容器按 schema 生成，首组默认可见，控件 id 与类型正确。"""
    src = _panel_src()
    render = _extract_render(src)
    out = _run_node(render)

    html = out["html"]
    # ① 每组一枚页签，序号 data-ext=0..n-1，第一组 active
    assert 'data-ext="0"' in html and 'data-ext="1"' in html, "页签未按分组生成"
    first_tab = html[html.index('class="cfg-subtab'):html.index('data-ext="1"')]
    assert " active" in first_tab, "第一组页签未默认选中"
    # ② 每组一个容器，只有第一组 active
    assert 'id="extGrp-0"' in html and 'id="extGrp-1"' in html, "分组容器未生成"
    assert 'ext-group active" id="extGrp-0"' in html, "第一组容器未默认显示"
    assert 'ext-group" id="extGrp-1"' in html, "非首组不应默认显示"
    # ③ 页签标题经 HTML 转义（后端标题含 <> 时不破坏 DOM 结构）
    assert "G1 &lt;斜体&gt;" in html, "标题未转义或丢失：%s" % html[:200]
    # ④ 控件 id / 类型
    assert 'id="extCfg_k_bool"' in html, "布尔字段控件缺失"
    assert '<option value="true">启用</option><option value="false">停用</option>' in html, \
        "布尔字段未渲染为启用/停用下拉"
    assert 'id="extCfg_k_secret"' in html and 'type="password"' in html, \
        "口令字段未渲染为密码框（会回显明文）"
    assert 'id="extCfg_k_int"' in html and 'type="number"' in html, "整数字段未渲染为数字框"
    assert 'id="extCfg_k_float"' in html and 'step="0.1"' in html, "浮点字段缺 step=0.1"
    assert '<option value="a">a</option><option value="b">b</option>' in html, \
        "枚举字段未按 options 渲染下拉"
    # ⑤ restart 标记与 hint
    assert "需重启" in html, "restart 标记未渲染"
    assert ">h1</div>" in html, "hint 未渲染"
    # ⑥ extCfgFields 收集齐全部字段（保存链路 collectExtConfig 的数据源）
    assert out["fields"] == ["k_bool", "k_secret", "k_int", "k_enum", "k_float"], \
        "字段收集不全或顺序错乱，保存会丢配置：%r" % out["fields"]


def test_ext_group_empty_schema_degrades():
    """schema 为空/缺失时显式降级提示，而不是渲染空壳页签。"""
    src = _panel_src()
    render = _extract_render(src)
    out = _run_node(render)
    assert out["emptyText"] == "无扩展配置项", \
        "空 schema 未显式降级：%r" % out["emptyText"]
    assert out["nullText"] == "无扩展配置项", \
        "schema 缺失（null）未显式降级：%r" % out["nullText"]
