# Python 后端项目题 · 5 道

所有题目使用 Python 3.12，本地验收使用进程内 WSGI、临时目录或 SQLite，无需启动依赖服务。

| 题目 | 难度 | 初始快照 |
| --- | --- | --- |
| [同一子应用多处挂载时正确生成 URL](prompts/ds20261201-agent-eval-pybackend05-001.txt) | 地狱 | [提交](https://github.com/yzz2861/agent_eval/commit/cbd569c447b3fd53f194cef9a306146ce6a07a59) |
| [SQLite 外部内容全文索引的安装与接管](prompts/ds20261201-agent-eval-pybackend05-002.txt) | 困难 | [提交](https://github.com/yzz2861/agent_eval/commit/f064da0b639bd9ff23044e1c14126668601a4a6b) |
| [带 NULL 和聚合结果的游标翻页查询](prompts/ds20261201-agent-eval-pybackend05-003.txt) | 地狱 | [提交](https://github.com/yzz2861/agent_eval/commit/5e800d83a0f0ae14210410c02fd97e51e2e3f1d5) |
| [多进程缓存的过期续算与旧值窗口](prompts/ds20261201-agent-eval-pybackend05-004.txt) | 困难 | [提交](https://github.com/yzz2861/agent_eval/commit/ebfa37cd99d7ef716ec452ad8af4b4276a8e2233) |
| [按记录版本识别嵌套字段名并回报原键](prompts/ds20261201-agent-eval-pybackend05-005.txt) | 困难 | [提交](https://github.com/yzz2861/agent_eval/commit/7f0792bd7a06f72e393ec866ac1e89e1502ccfe1) |

## 基线复现

### 同一子应用多处挂载时正确生成 URL

Python 3.12 在源码目录直接运行，项目无第三方运行时依赖。

`PYTHONDONTWRITEBYTECODE=1 PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 PYTHONPATH=. python -m unittest -q test.test_mount test.test_router`

### SQLite 外部内容全文索引的安装与接管

Python 3.12 在源码目录直接运行，项目无第三方运行时依赖。 Python 自带 SQLite 启用 FTS5。

`PYTHONDONTWRITEBYTECODE=1 PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 PYTHONPATH=. python -m unittest -q tests.sqlite.TestFTS5`

### 带 NULL 和聚合结果的游标翻页查询

Python 3.12 在源码目录直接运行，项目无第三方运行时依赖。

`PYTHONDONTWRITEBYTECODE=1 PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 PYTHONPATH=. python -m unittest -q pypika.tests.test_selects.OrderByTests pypika.tests.test_tuples`

### 多进程缓存的过期续算与旧值窗口

Python 3.12 在源码目录直接运行，项目无第三方运行时依赖。 基线测试安装 pytest。

`PYTHONDONTWRITEBYTECODE=1 PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 PYTHONPATH=. python -m pytest -q -o addopts= tests/test_recipes.py`

### 按记录版本识别嵌套字段名并回报原键

Python 3.12 在源码目录直接运行，项目无第三方运行时依赖。 基线测试安装 pytest, simplejson。

`PYTHONDONTWRITEBYTECODE=1 PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 PYTHONPATH=src:. python -m pytest -q -o addopts= tests/test_deserialization.py tests/test_serialization.py tests/test_error_store.py`
