# -*- coding: utf-8 -*-
"""静态未定义名检查器（P3 模块拆分专用安全网）。

为什么需要它
------------
把函数从一个 8000 行的单文件搬进独立模块时，最容易犯的错是「某处引用了没搬过来
（也没写 ns. 前缀）的全局名」。这类错误的表现很恶劣：
  - `py_compile` 查不出来（语法完全合法）；
  - 导入模块时也不报错（Python 只在**执行到那一行**时才抛 NameError）；
  - 单测只能覆盖被走到的分支，够不着冷门路径。
于是它会在某条少人走的分支里静默潜伏，直到现场触发才炸 —— 与本项目历史上那些
"交付后才发现"的缺陷同一类（v1.2.13 交付包里的 `zipfile` 缺 import 就是本工具
第一次运行就抓出来的实例：导出配置 / 导入配置 / 下载诊断包三个面板功能全 500）。

所以这里做**纯静态**检查：把「文件里所有已绑定的名字」与「所有被读取的名字」对齐，
差集即为可疑的未定义名。

能力与边界
----------
- 支持：import / 赋值 / 增删改目标 / def / class / global / nonlocal / 参数 /
  for 与 with 与 except 目标 / 推导式目标 / 海象运算符 / lambda 参数 /
  嵌套作用域闭包 / 嵌套 def 的装饰器与默认值（在**外层**求值）。
- 不解析：`globals()["x"] = ...` 这类动态写入，**须显式登记进 KNOWN_DYNAMIC_WRITES**。
  这个白名单本身就是价值：它让"隐藏写入"变得可见、可审计。
- 已知不精确处：星号导入（`from x import *`）无法静态推断，故遇到时直接报错退出，
  逼人显式列出（本项目不使用星号导入）。

用法
----
    python 01_系统源码/tools/check_undefined.py 01_系统源码/alarm.py [更多文件...]
    python 01_系统源码/tools/check_undefined.py --all      # 检查 01_系统源码/ 下全部 .py

退出码：0 = 全部通过；1 = 存在可疑未定义名；2 = 用法错误。
"""
import ast  # 解析源码为语法树
import builtins  # 内置名表（len/print/Exception 等）
import os  # 路径处理
import sys  # 命令行参数与退出码

BUILTINS = set(dir(builtins))  # 全部内置名

# 已知的动态写入名字：源码里用 globals()["名字"] = 值 显式赋值。
# 静态分析看不到这种写入，故在此白名单里逐个登记；每新增一处都必须登记。
KNOWN_DYNAMIC_WRITES = {
    "_time_offset",  # ntp_server.py: globals()["_time_offset"] = ...（holdover 外推 / 步进成功归零）
    "__name__",      # 以下由解释器注入到每个模块
    "__file__",
    "__doc__",
    "__package__",
    "__spec__",
    "__loader__",
    "__builtins__",
}


class _Scope:
    """一个作用域（模块 / 函数 / 类）里被绑定的名字与被读取的名字。"""

    def __init__(self):
        self.bound = set()  # 本作用域绑定的名字
        self.loads = []  # [(名字, 行号)]
        self.globals_decl = set()  # 声明为 global 的名字
        self.nonlocals_decl = set()  # 声明为 nonlocal 的名字
        self.params = set()  # 函数参数名（区分"参数自增"与"漏声明 global"）
        self.plain_stores = []  # [(名字, 行号)] 普通赋值（含 for/with 目标等）
        self.aug_targets = []  # [(名字, 行号)] 增强赋值目标（x += 1 隐含一次读取）


def _scope_statements(body):
    """产出当前作用域内的全部语句（含 if/try/for 内部），但不进入嵌套 def/class 的函数体。

    为什么需要它：`ast.walk()` 会一路走进嵌套函数的函数体，导致内层函数的语句被
    错误地归因到外层作用域（本工具初版就因此产生大量重复且错位的报项）。
    """
    out = []
    stack = list(body)  # 待处理语句栈
    while stack:
        stmt = stack.pop()
        out.append(stmt)
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue  # 嵌套定义：名字绑在本层，但其函数体属于下一层，交给 recurse
        for child in ast.iter_child_nodes(stmt):
            if isinstance(child, ast.stmt):
                stack.append(child)
    return out


def _iter_scoped(stmt):
    """产出 stmt 子树中属于**本作用域**的节点：遇到嵌套 def/class 立即剪枝。

    【v1.6.2 现场事故的守门漏洞】初版这里直接 `ast.walk(stmt)`，会把类体里
    所有方法的局部名误并入模块级 bound —— 于是"某名字其实是兄弟函数的局部名"
    （web.py 的 `_skip_pw`：定义在 _post_password_change_routes 尾部，do_POST
    引用却 NameError）被判为可见，函数级检查形同虚设，只能查出"全文件都没
    定义过"的名字。剪枝后嵌套定义体内的绑定/读取不再泄漏到外层作用域；
    其装饰器与参数默认值仍由 _collect 单独按"在本层求值"处理。
    """
    stack = [stmt]
    while stack:
        n = stack.pop()
        yield n
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            # 本节点是定义语句：名字绑定在**本层**（def 在外层执行），但其函数体/类体
            # 属于内层作用域，整体不下钻 —— 名字绑定与装饰器/默认值由 _collect 单独处理。
            continue
        for c in ast.iter_child_nodes(n):
            stack.append(c)  # 嵌套 def 会在出栈时命中上面的剪枝分支


def _collect(scope, body):
    """收集一个作用域内的绑定名与读取名，并处理嵌套 def 的装饰器/默认值（在外层求值）。"""
    for stmt in _scope_statements(body):
        for node in _iter_scoped(stmt):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                scope.bound.add(node.name)  # 定义名绑在本层
                # 装饰器与参数默认值/注解在**本层**求值，必须算本层的读取
                for dec in node.decorator_list:
                    for d in ast.walk(dec):
                        if isinstance(d, ast.Name) and isinstance(d.ctx, ast.Load):
                            scope.loads.append((d.id, d.lineno))
                exprs = []  # 本层求值的其它表达式
                if isinstance(node, ast.ClassDef):
                    exprs += list(node.bases) + [k.value for k in node.keywords]  # 类基类/关键字参数
                else:
                    a = node.args
                    exprs += list(a.defaults) + [d for d in (a.kw_defaults or []) if d is not None]
                for e in exprs:
                    for d in ast.walk(e):
                        if isinstance(d, ast.Name) and isinstance(d.ctx, ast.Load):
                            scope.loads.append((d.id, d.lineno))
            elif isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
                scope.bound.add(node.id)
                scope.plain_stores.append((node.id, node.lineno))
            elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
                scope.loads.append((node.id, node.lineno))
            elif isinstance(node, ast.AugAssign) and isinstance(node.target, ast.Name):
                # x += 1 同时隐含一次读取：若 x 实为局部变量且此前未赋值，运行即 UnboundLocalError
                scope.aug_targets.append((node.target.id, node.lineno))
            elif isinstance(node, ast.Global):
                scope.globals_decl |= set(node.names)
            elif isinstance(node, ast.Nonlocal):
                scope.nonlocals_decl |= set(node.names)
            elif isinstance(node, (ast.Import, ast.ImportFrom)):
                if isinstance(node, ast.ImportFrom) and any(a.name == "*" for a in node.names):
                    raise ValueError("检测到星号导入（from %s import *）：静态分析无法推断其引入的名字，"
                                     "请改为显式导入" % node.module)
                for a in node.names:
                    scope.bound.add(a.asname or a.name.split(".")[0])
            elif isinstance(node, ast.arg):
                scope.bound.add(node.arg)
            elif isinstance(node, ast.ExceptHandler) and node.name:
                scope.bound.add(node.name)
    return scope


def check_file(path):
    """检查单个文件，返回去重后的问题列表。"""
    with open(path, encoding="utf-8") as f:
        src = f.read()
    tree = ast.parse(src, filename=path)

    module_scope = _Scope()
    _collect(module_scope, tree.body)
    # 模块级：global 声明在模块层无意义，直接并入绑定
    module_bound = set(module_scope.bound) | KNOWN_DYNAMIC_WRITES

    problems = []  # 去重收集

    def report(name, lineno, where):
        msg = f"{path}:{lineno} 未定义名 {name!r}（在 {where} 内）"
        if msg not in problems:
            problems.append(msg)

    def check_scope(node, enclosing, where):
        """递归检查一个函数/类节点。enclosing 是从外到内的可闭包名字列表。"""
        body = node.body
        scope = _Scope()
        _collect(scope, body)
        if hasattr(node, "args"):  # 函数参数绑定在本层（剪枝后不再经由模块级泄漏补上）
            a = node.args
            arg_names = {x.arg for x in (list(getattr(a, "posonlyargs", [])) + list(a.args)
                                         + ([a.vararg] if a.vararg else [])
                                         + list(a.kwonlyargs)
                                         + ([a.kwarg] if a.kwarg else []))}
            scope.bound |= arg_names
            scope.params |= arg_names
        visible = set(module_bound)
        for env in enclosing:
            visible |= env
        visible |= scope.bound
        for name, lineno in scope.loads:
            if name in scope.globals_decl or name in scope.nonlocals_decl:
                continue  # 显式声明为外部/外层名，交由对应层判定
            if name in visible or name in BUILTINS:
                continue
            report(name, lineno, where)
        # ---- 增强赋值目标检查（v1.6.2 现场第二缺陷的守门）----
        # sync_loop 曾对模块级计数器 `_offset_over_count += 1` 漏写 global 声明：
        # 该名字因函数内另有赋值而被 Python 判为局部变量，首次执行到 += 即
        # UnboundLocalError，同步线程整体死亡（自 v1.2.13 潜伏）。判据：
        # 增强赋值目标若既未声明 global/nonlocal、也不是参数、且函数内在此行
        # 之前没有任何普通赋值 —— 则该 += 必然读未绑定局部，执行即崩。
        for name, lineno in scope.aug_targets:
            if (name in scope.globals_decl or name in scope.nonlocals_decl
                    or name in scope.params or name in BUILTINS):
                continue
            if any(n == name and l < lineno for n, l in scope.plain_stores):
                continue  # 前序普通赋值已建立局部绑定（如 x = 0; x += 1）
            msg = (f"{path}:{lineno} 增强赋值 {name!r}（在 {where} 内）此前无任何赋值，"
                   "也未声明 global/nonlocal —— 若该名字在模块层存在，疑似漏写 global 声明"
                   "（执行到即 UnboundLocalError）")
            if msg not in problems:  # 同一语句可能被遍历多次，按消息去重
                problems.append(msg)
        # 类体里的绑定对方法不可见（Python 语义），故类内方法不继承类层绑定
        inner_enclosing = enclosing if isinstance(node, ast.ClassDef) else enclosing + [scope.bound]
        for stmt in _scope_statements(body):
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                check_scope(stmt, inner_enclosing,
                            f"{where}.{stmt.name}" if where else stmt.name)

    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            check_scope(node, [], node.name)

    return problems


def collect_targets(arg):
    """把命令行参数解析成待检查文件列表。"""
    if arg == ["--all"]:
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # 01_系统源码/
        files = []
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if d not in ("__pycache__", ".git", "frontend")]
            files += [os.path.join(dirpath, fn) for fn in filenames if fn.endswith(".py")]
        return sorted(files)
    return arg


def main():
    """命令行入口。"""
    args = sys.argv[1:]
    if not args:
        print(__doc__)
        return 2
    files = collect_targets(args)
    all_problems = []
    for p in files:
        try:
            all_problems.extend(check_file(p))
        except SyntaxError as e:
            all_problems.append(f"{p}: 语法错误 {e}")
        except ValueError as e:
            all_problems.append(f"{p}: {e}")
    if all_problems:
        print("[未定义名检查] 发现可疑项：")
        for p in all_problems:
            print(f"  - {p}")
        print(f"[未定义名检查] 共 {len(all_problems)} 项，检查 {len(files)} 个文件")
        return 1
    print(f"[未定义名检查] OK：{len(files)} 个文件，未发现未定义名")
    return 0


if __name__ == "__main__":
    sys.exit(main())
