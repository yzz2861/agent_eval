# 预览文档会话准备/确认回调演示

这个目录演示 Flask 为服务端会话插件新增的两阶段会话协议：视图返回的预览流
成功起流后才认可这次读写；首块渲染失败时，后端能区分错误发生在响应定稿前还是
启动后，并准确回收准备态。

## 文件

- preview_backend.py：PreviewStore（线程安全的内存服务端存储）与
  PreviewSessionInterface，实现 prepare_session / confirm_session /
  abort_session 三个回调，记录每次状态迁移与事件。
- demo_app.py：Flask 应用，包含三个场景路由和 /landing、/state 辅助路由。
- run_demo.py：依次运行三个场景，生成 report.json 与 REPORT.md，并校验核心不变量。
- REPORT.md / report.json：最近一次运行的对照证据（自动生成）。

## 运行

在仓库根目录使用项目虚拟环境（Flask 源码在 src/ 下）：

    PYTHONPATH=src .venv/bin/python session_lifecycle_demo/run_demo.py

若已以可编辑方式安装 Flask，直接：

    python session_lifecycle_demo/run_demo.py

脚本先用直接 WSGI 调用捕获 start_response 收到的状态行和响应头（即浏览器所得
会话指令 Set-Cookie），再驱动响应迭代器观察首块失败；随后尝试在 127.0.0.1
随机端口启动 Werkzeug 开发服务器，用 http.client 做真实回环 HTTP 对照。
当前 worker 沙箱禁止 socket bind，HTTP 段会记录 transport_error 并跳过；
在普通机器上该段会输出线上状态/头对照表。

## 三个场景的预期对照

1. 普通重定向 /go-redirect：302 + Set-Cookie，重定向响应体正常产出，
   事件 prepare -> confirm，后端记录 committed；携带 Cookie 访问 /landing
   可读到已提交状态。
2. 空流 /empty-stream：200 + Set-Cookie，响应体为 0 字节；空迭代器正常耗尽
   即视为起流成功，事件 prepare -> confirm，后端 committed。
3. 首块失败 /first-chunk-fail：start_response 已记录 200 和定稿的
   Set-Cookie，但迭代第一块时抛出 PreviewRenderError；框架回调
   abort(phase=stream, confirmed=False)，后端把 prepared 记录回收为
   rolled_back。真实服务器若在首字节写出前失败，会回滚响应头并改发 500，
   浏览器在线上看不到原 Set-Cookie，但后端准备态同样已回收。

## 框架 API

SessionInterface 新增：

- prepare_session(app, session, response)：响应定稿阶段调用，默认实现委托
  save_session，因此只实现 open_session/save_session 的旧接口时机完全不变。
- confirm_session(app, session, response)：首个数据块成功产出（或空流耗尽）
  后恰好调用一次，默认空实现。
- abort_session(app, session, response, exc, *, phase, confirmed)：响应无法
  确认时回收准备态，默认空实现；phase 取 SessionCallbackPhase 的
  FINALIZE / STREAM / CLOSE。

注意 confirm/abort 在 WSGI 服务器迭代响应体时执行，此时请求上下文通常已弹出，
回调内应使用传入的 app/session/response，而不是 session/current_app 代理。
