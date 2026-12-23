# -*- coding: utf-8 -*-
"""用 Node 对面板统一调用门面 api() 做真实行为验证（pytest 驱动）。

为什么需要这个测试
------------------
面板 JS 的行为 pytest 完全覆盖不到 —— 它既不走 import 也不被 Python 执行。
历史上"服务端返回非 JSON → 面板一律显示'网络错误'"那次事故，正是因为这一层
没有任何自动化验证：语法检查全绿，故障却在现场藏了很久。

本测试把 dashboard.html 里真实的 api() 源码切片出来，在 Node 里替换掉 fetch
与 window，用四种桩响应跑真实代码路径，断言它确实做到了三件事：
  ① 响应不是 JSON 时，错误消息里带上接口 URL 与服务端原文片段（排障的关键信息）；
  ② 网络层异常时带上 URL，而不是干巴巴的 "Failed to fetch"；
  ③ 401 触发跳转登录，同时把响应交还调用方（既有的 if(r.status===401) 分支照旧生效）。

Node 缺失时跳过：与 check_js.py 立场一致 —— 缺工具可以告警，但不能假装通过。
"""
import os
import re
import shutil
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

# 门面区块在源码中的起止锚点（must be stable，否则本测试会显式失败而非静默降级）
GUARD_START = "const _rawFetch = window.fetch.bind(window);"
API_SIG = "async function api(url, opts){"


def _panel_src():
    """取展开分部后的完整面板源码（与构建产物同源）。"""
    from frontend_parts import read_page  # 与 embed_frontend / check_js 共用解析器
    return read_page("dashboard.html")


def _extract_facade(src):
    """从面板源码里切出 api() 门面区块的完整源码文本。"""
    i = src.find(GUARD_START)  # 区块起点
    assert i >= 0, "未在面板源码中找到 api() 门面起始锚点 %r" % GUARD_START
    j = src.find(API_SIG, i)  # api 函数签名位置
    assert j >= 0, "未在面板源码中找到 api() 定义"
    k = src.index("\n}\n", j)  # 函数以列 0 的 } 结束
    return src[i:k + 3]  # 含结尾换行


HARNESS = r"""
// 由 tests/test_frontend_api_facade.py 生成的临时探针；被测代码取自面板源码真身。
// 注意：门面在加载瞬间就执行 `window.fetch.bind(window)` 固化了引用，
// 因此这里必须先挂一个"调度桩"，后续靠切换 __stub 变更行为（与浏览器真实加载顺序一致）。
globalThis.__stub = function(){ return Promise.reject(new Error('STUB_NOT_SET')); };
globalThis.window = {
  location: {href: '/dashboard'},
  fetch: function(url, opts){ return globalThis.__stub(url, opts); }
};
%s

function setStub(status, body, opts){
  opts = opts || {};
  globalThis.__stub = function(url){
    if(opts.throwNet){ return Promise.reject(new TypeError('Failed to fetch')); }
    return Promise.resolve({
      status: status,
      ok: status >= 200 && status < 300,
      headers: {get: function(){ return null; }},
      text: function(){ return Promise.resolve(body); }
    });
  };
}

function run(label, status, body, opts){
  window.location.href = '/dashboard';
  setStub(status, body, opts);
  return api(opts && opts.url ? opts.url : '/api/probe', undefined).then(function(r){
    return r.json().then(
      function(d){ return {label: label, threw: false, msg: '', data: d,
                           redirected: window.location.href !== '/dashboard'}; },
      function(e){ return {label: label, threw: true, msg: String(e.message || e),
                           redirected: window.location.href !== '/dashboard'}; }
    );
  });
}

var results = [];
run('nonjson', 500, '<html>Internal Server Error</html>')
  .then(function(r){ results.push(r);
    return run('netfail', 0, '', {throwNet: true}); })
  .then(function(r){ results.push(r);
    return run('login401', 401, '{"error":"未登录"}'); })
  .then(function(r){ results.push(r);
    return run('ok', 200, '{"ok":true,"n":7}'); })
  .then(function(r){ results.push(r);
    console.log(JSON.stringify(results)); })
  .catch(function(e){ console.log(JSON.stringify([{label:'__harness_error__', msg:String(e)}])); });
"""


def test_api_facade_behaviour():
    """四种桩响应下的真实行为：重点是错误信息是否携带 URL 与服务端原文。"""
    if not NODE:  # 条件判断：条件成立时执行
        pytest.skip(_NODE_SKIP_REASON)
    src = _panel_src()  # 展开分部后的面板源码
    facade = _extract_facade(src)  # 切出门面区块真实源码

    with tempfile.TemporaryDirectory() as d:  # 使用上下文管理器自动管理资源
        js = os.path.join(d, "probe.js")  # 临时探针
        with open(js, "w", encoding="utf-8") as f:
            f.write(HARNESS % facade)  # 把真实门面代码注入探针
        proc = subprocess.run([NODE, js], capture_output=True, text=True,
                                encoding="utf-8", errors="replace", timeout=60)
        assert proc.returncode == 0, "Node 探针执行失败：%s" % (proc.stderr or "")[:800]
        import json
        results = json.loads(proc.stdout.strip().splitlines()[-1])  # 取最后一行 JSON

    assert results[0].get("label") != "__harness_error__", \
        "探针自身出错：%s" % results[0].get("msg")
    by = {r["label"]: r for r in results}  # 按场景索引结果

    # ① 非 JSON 响应：必须给出 URL + HTTP 状态 + 服务端原文片段
    assert by["nonjson"]["threw"], "服务端返回非 JSON 时没有抛错，调用方会拿到坏数据"
    msg = by["nonjson"]["msg"]
    assert "/api/probe" in msg, "错误消息缺少接口 URL，现场无法定位是哪个接口：%s" % msg
    assert "Internal Server Error" in msg, \
        "错误消息缺少服务端响应原文片段 —— 这正是历史上被吞掉的关键信息：%s" % msg
    assert "500" in msg, "错误消息缺少 HTTP 状态码：%s" % msg

    # ② 网络层异常：必须带上 URL，而不是裸 "Failed to fetch"
    assert by["netfail"]["threw"], "网络失败没有抛错，调用方会静默继续"
    assert "/api/probe" in by["netfail"]["msg"], \
        "网络失败的错误消息缺少 URL：%s" % by["netfail"]["msg"]

    # ③ 401：触发跳转登录，同时仍把响应交还调用方（兼容既有的*)
    assert by["login401"]["redirected"], "401 未跳转到登录页"
    assert not by["login401"]["threw"], \
        "401 时不该把响应 body 解析成错误：调用方普遍写的 if(r.status===401) 需要能读到响应"

    # ④ 正常路径：必须原样工作（回归保护）
    assert not by["ok"]["threw"], "正常 JSON 响应被误判为错误"
    assert by["ok"]["data"]["n"] == 7, "正常响应数据被篡改：%r" % by["ok"]["data"]
    assert not by["ok"]["redirected"], "正常请求不应触发登录跳转"


def test_no_bare_fetch_left_in_panel():
    """全部面板请求必须走 api() 门面；残留裸 fetch 意味着某处重新绕开了统一处理。"""
    src = _panel_src()  # 面板完整源码
    # 排除门面自身对原生 fetch 的唯一引用（_rawFetch = window.fetch.bind）
    body = src.replace("window.fetch.bind(window)", "window.fetch·bind(window)")
    leftovers = [m.start() for m in re.finditer(r"(?<![.\w])fetch\s*\(", body)]
    sample = {body[max(0, i - 60):i + 40] for i in leftovers[:3]}
    assert not leftovers, ("面板仍有 %d 处直接调用 fetch(，绕过了 api() 门面 —— "
                           "这些点的 401 与报错信息将不再统一。样例：%s"
                           % (len(leftovers), sample))
