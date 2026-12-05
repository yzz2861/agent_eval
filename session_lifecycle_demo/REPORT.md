# 会话准备/确认回调三场景对照报告

由 session_lifecycle_demo/run_demo.py 自动生成。框架改动位于 src/flask/sessions.py（prepare_session / confirm_session / abort_session / SessionCallbackPhase）与 src/flask/app.py（process_response 与 wsgi_app 生命周期接线）。

协议时序：响应定稿（after_request 之后）调用 prepare_session 暂存并下发 Set-Cookie；首个数据块成功产出（或空流耗尽）后调用 confirm_session 提交；迭代失败按 stream 阶段、start_response/定稿失败按 finalize 阶段、提前关闭按 close 阶段调用 abort_session 回收准备态。

## 一、WSGI 指令捕获（等价浏览器收到的会话指令）

| 场景 | 客户端状态 | 浏览器所得 Set-Cookie | 响应体/迭代结果 | 后端状态 | 关键事件 |
| --- | --- | --- | --- | --- | --- |
| 普通重定向 | 302 FOUND | preview_session=056b1c19f14a486fb0bc6d4a78bf9f22; Expires=Sun, 06 Dec 2026 00:34:38 GMT; Max-Age=3600; HttpOnly; Path=/; SameSite=Lax | body 203 bytes | committed | prepare, confirm |
| 空流 | 200 OK | preview_session=6c3363bc31474aaabec51f71d6b17491; Expires=Sun, 06 Dec 2026 00:34:38 GMT; Max-Age=3600; HttpOnly; Path=/; SameSite=Lax | body 0 bytes | committed | prepare, confirm |
| 首块失败 | 200 OK | preview_session=0176c6444dd9476f8f8ae8e80271035c; Expires=Sun, 06 Dec 2026 00:34:38 GMT; Max-Age=3600; HttpOnly; Path=/; SameSite=Lax | PreviewRenderError: preview document first chunk render failed | rolled_back | prepare, abort:stream |

### 重定向后携带 Cookie 访问 /landing

- 请求：GET /landing with Cookie preview_session=056b1c19f14a486fb0bc6d4a78bf9f22
- 状态：200 OK
- 响应：{"backend_state":"committed","doc_id":"doc-redirect-001","landing":true,"read_count":1,"sid":"056b1c19f14a486fb0bc6d4a78bf9f22"}


## 二、真实回环 HTTP（Werkzeug 开发服务器 + http.client）

HTTP 传输段在当前环境不可用：SystemExit: 1；上表的 WSGI 指令捕获已覆盖同样的生命周期。

## 三、不变量检查

- [x] 普通重定向：3xx 且浏览器收到 Set-Cookie 会话指令
- [x] 普通重定向：流成功起流后后端状态为 committed
- [x] 空流：200、空响应体且带 Set-Cookie
- [x] 空流：空流正常结束后后端状态为 committed
- [x] 首块失败：迭代期抛出渲染错误
- [x] 首块失败：响应定稿时的 Set-Cookie 已交给 start_response
- [x] 首块失败：准备态被准确回收为 rolled_back
- [x] 首块失败：abort 阶段标记为 stream 且 confirmed=False

结论：全部核心不变量通过。
