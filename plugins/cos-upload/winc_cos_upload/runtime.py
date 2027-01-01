"""Winc code-plugin runtime: JSON-RPC transport, button action, UI feedback."""

from __future__ import annotations

import copy
import datetime
import json
import os
import sys
import threading
import traceback

from .config import build_config
from .cos import CosClient, RetryPolicy
from .download import DownloadEngine
from .engine import EngineCallbacks, SyncEngine
from .errors import ConfigError, LockBusyError, OperationCanceled, StateError
from .scanner import workspace_is_empty
from .state import StateStore, default_state_dir

STATUS_ID = "cos"
_NO_INTERACTION = -32004
_ASK_BUSY = -32008
_UNSET = object()


def clip(text, limit):
    text = str(text)
    if len(text) <= limit:
        return text
    if limit <= 1:
        return text[:limit]
    return text[: limit - 1] + "…"


def encode_message(message):
    body = json.dumps(message, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return f"Content-Length: {len(body)}\r\n\r\n".encode("ascii") + body


def read_message(stream):
    """Read one Content-Length framed JSON-RPC message; None on EOF."""
    length = None
    while True:
        line = stream.readline()
        if not line:
            return None
        stripped = line.strip()
        if not stripped:
            break
        name, _, value = stripped.partition(b":")
        if name.strip().lower() == b"content-length":
            try:
                length = int(value.strip())
            except ValueError:
                raise ValueError("invalid Content-Length header") from None
    if length is None or length < 0:
        raise ValueError("missing Content-Length header")
    data = stream.read(length)
    if data is None or len(data) < length:
        return None
    try:
        return json.loads(data.decode("utf-8"))
    except (UnicodeError, json.JSONDecodeError) as error:
        raise ValueError(f"invalid JSON message: {error}") from None


class RpcError(Exception):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code
        self.message = message


class HostStopped(Exception):
    pass


class _PendingResponse:
    __slots__ = ("event", "response")

    def __init__(self):
        self.event = threading.Event()
        self.response = None


class WincHost:
    """JSON-RPC 2.0 connection to Winc over stdin/stdout."""

    def __init__(self, reader, writer, log=None):
        self.reader = reader
        self.writer = writer
        self._log = log or (lambda message: None)
        self.stop_event = threading.Event()
        self.on_message = None
        self._write_lock = threading.Lock()
        self._pending_lock = threading.Lock()
        self._pending = {}
        self._next_id = 1

    def _send(self, message):
        data = encode_message(message)
        try:
            with self._write_lock:
                if self.stop_event.is_set():
                    raise HostStopped()
                self.writer.write(data)
                self.writer.flush()
        except HostStopped:
            raise
        except (OSError, ValueError) as error:
            self.stop_event.set()
            raise HostStopped() from error

    def notify(self, method, params):
        self._send({"jsonrpc": "2.0", "method": method, "params": params})

    def request(self, method, params):
        pending = _PendingResponse()
        with self._pending_lock:
            message_id = self._next_id
            self._next_id += 1
            self._pending[message_id] = pending
        try:
            self._send(
                {
                    "jsonrpc": "2.0",
                    "id": message_id,
                    "method": method,
                    "params": params,
                }
            )
        except HostStopped:
            with self._pending_lock:
                self._pending.pop(message_id, None)
            raise
        while not pending.event.wait(0.25):
            if self.stop_event.is_set():
                with self._pending_lock:
                    self._pending.pop(message_id, None)
                raise HostStopped()
        with self._pending_lock:
            self._pending.pop(message_id, None)
        if self.stop_event.is_set() and pending.response is None:
            raise HostStopped()
        response = pending.response or {}
        error = response.get("error")
        if error is not None:
            if isinstance(error, dict):
                code = error.get("code", -32000)
                message = error.get("message", "request failed")
                try:
                    code = int(code)
                except (TypeError, ValueError):
                    code = -32000
            else:
                code, message = -32000, str(error)
            raise RpcError(code, str(message))
        return response.get("result")

    def _wake_pending(self):
        with self._pending_lock:
            pending = list(self._pending.values())
        for holder in pending:
            holder.event.set()

    def read_loop(self):
        while not self.stop_event.is_set():
            try:
                message = read_message(self.reader)
            except ValueError as error:
                self._log(f"协议读取失败：{error}")
                break
            if message is None:
                break
            if not isinstance(message, dict):
                continue
            method = message.get("method")
            if method is None:
                if "id" in message and ("result" in message or "error" in message):
                    with self._pending_lock:
                        holder = self._pending.get(message.get("id"))
                    if holder is not None:
                        holder.response = message
                        holder.event.set()
                continue
            if method == "winc/exit":
                break
            if self.on_message is not None:
                try:
                    self.on_message(method, message.get("params") or {})
                except Exception as error:  # keep reading; never die on one message
                    self._log(f"处理 {method} 时发生内部错误：{type(error).__name__}: {error}")
            if "id" in message:
                try:
                    self._send({"jsonrpc": "2.0", "id": message.get("id"), "result": None})
                except HostStopped:
                    break
        self.stop_event.set()
        self._wake_pending()


class _Task:
    def __init__(self, kind="upload", auto=False):
        self.kind = kind
        self.auto = auto
        self.cancel_event = threading.Event()
        self.thread = None
        self.done = threading.Event()


class _PendingConfirmation:
    def __init__(self, pick_params, count, title):
        self.pick_params = pick_params
        self.count = count
        self.title = title
        self.event = threading.Event()
        self.result = None


def default_client_factory(config):
    return CosClient(
        region=config.target.region,
        bucket=config.target.bucket,
        secret_id=config.secret_id,
        secret_key=config.secret_key,
        retry=RetryPolicy(),
    )


def format_result_notification(result):
    """Return (message, error_level) for a finished engine run."""
    if result.declined:
        return "已取消接管远端清单，未写入任何远端对象。", False
    if result.fatal:
        message = f"COS 上传中止：{result.fatal}"
        if any(
            (
                result.added,
                result.updated,
                result.moved,
                result.deleted,
                result.adopted,
                result.failed,
                result.conflicts,
            )
        ):
            message += f"。已完成部分：{result.counts_text()}"
        if result.backup_warning:
            message += "。远端清单备份失败，详见插件日志"
        auth_codes = (
            "AccessDenied",
            "InvalidAccessKeyId",
            "SignatureDoesNotMatch",
            "NoSuchBucket",
            "InvalidBucketName",
            "Unauthorized",
        )
        if any(code in result.fatal for code in auth_codes):
            message += "。请检查 SecretId/SecretKey、存储桶名称与访问权限"
        return clip(message, 490), True
    if result.canceled:
        message = f"COS 上传已取消：{result.counts_text()}。已完成的更改不会回滚"
        if result.backup_warning:
            message += "；远端清单备份失败，详见插件日志"
        return clip(message, 490), False
    changed = any(
        (result.added, result.updated, result.moved, result.deleted, result.adopted)
    )
    problematic = bool(result.conflicts or result.failed)
    if not changed and not problematic:
        message = f"没有需要上传的变更（{result.counts_text()}）"
        if result.backup_warning:
            message += "；远端清单备份失败，详见插件日志"
        return clip(message, 490), False
    if not changed and problematic:
        message = f"COS 上传完成但存在问题：{result.counts_text()}。详情见插件日志"
        if result.backup_warning:
            message += "；远端清单备份失败"
        return clip(message, 490), result.failed > 0
    message = f"COS 上传完成：{result.counts_text()}"
    if problematic:
        message += "。部分项未处理，详情见插件日志"
    if result.backup_warning:
        message += "；远端清单备份失败，详见插件日志"
    return clip(message, 490), result.failed > 0


_AUTH_HINT_CODES = (
    "AccessDenied",
    "InvalidAccessKeyId",
    "SignatureDoesNotMatch",
    "NoSuchBucket",
    "InvalidBucketName",
    "Unauthorized",
)


def _download_counts(result):
    text = f"下载 {result.downloaded} 个文件"
    if result.skipped:
        text += f"，跳过 {result.skipped} 个"
    if result.failed:
        text += f"，失败 {result.failed} 个"
    return text


def format_download_notification(result):
    """Return (message, error_level) for a finished download run."""
    if result.not_found:
        return (
            clip(f"COS没有这个工作区：{result.scope} 下没有可下载的文件。", 490),
            False,
        )
    counts = _download_counts(result)
    if result.fatal:
        message = f"COS 下载中止：{result.fatal}"
        if result.downloaded or result.skipped or result.failed:
            message += f"。已完成部分：{counts}"
        if any(code in result.fatal for code in _AUTH_HINT_CODES):
            message += "。请检查 SecretId/SecretKey、存储桶名称与访问权限"
        message += "。请清空工作区文件夹后再次点击按钮重新下载"
        return clip(message, 490), True
    if result.canceled:
        return (
            clip(
                f"COS 下载已取消：{counts}。已下载的文件不会回滚；"
                "请清空工作区文件夹后再次点击按钮重新下载",
                490,
            ),
            False,
        )
    message = f"COS 下载完成：{counts}"
    if result.skipped or result.failed:
        message += "。未下载项详情见插件日志"
    return clip(message, 490), result.failed > 0


class PluginRuntime:
    def __init__(
        self,
        host,
        *,
        client_factory=None,
        state_dir=None,
        log_sink=None,
        clock=None,
    ):
        self.host = host
        self.settings = {}
        self.workspace_root = None
        self.workspace_remote = False
        self._client_factory = client_factory or default_client_factory
        self._state_dir = state_dir
        self._log_sink = log_sink or (lambda line: print(line, file=sys.stderr, flush=True))
        self._clock = clock or (lambda: datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
        self._task = None
        self._task_lock = threading.Lock()
        self._render_lock = threading.RLock()
        self._base_status = None
        self._shown_status = _UNSET
        self._pending_confirm = None
        self._confirm_pick_open = False
        self._cancel_ask_open = False
        self._auto_lock = threading.Lock()
        self._auto_timer = None
        self._auto_generation = 0

    # ------------------------------------------------------------------ output

    def _log(self, message):
        text = "" if message is None else str(message)
        for line in text.splitlines() or [""]:
            try:
                self._log_sink(f"[{self._clock()}] {line}")
            except Exception:
                pass

    def _notify(self, message, error=False):
        params = {"message": clip(message, 500)}
        if error:
            params["level"] = "error"
        try:
            self.host.notify("winc/notify", params)
        except HostStopped:
            pass

    # ------------------------------------------------------------------ status

    def _render_status_locked(self):
        pending = self._pending_confirm
        if pending is not None:
            desired = ("COS 等待确认（点击）", pending.title)
        else:
            desired = self._base_status
        if desired == self._shown_status:
            return
        if desired is None:
            if self._shown_status is _UNSET:
                self._shown_status = None
                return
            params = {"id": STATUS_ID, "text": None}
        else:
            params = {
                "id": STATUS_ID,
                "text": clip(desired[0], 48),
                "tooltip": clip(desired[1] or "", 500),
            }
        self._shown_status = desired
        try:
            self.host.notify("winc/setStatus", params)
        except HostStopped:
            pass

    def _set_progress(self, text, tooltip=""):
        with self._render_lock:
            self._base_status = (text, tooltip or "")
            self._render_status_locked()

    def _clear_status(self):
        with self._render_lock:
            self._base_status = None
            self._pending_confirm = None
            self._render_status_locked()

    # ----------------------------------------------------------- confirmation

    @staticmethod
    def _interpret_pick(result, count):
        if isinstance(result, dict):
            index = result.get("index")
            if isinstance(index, int) and not isinstance(index, bool) and 0 <= index < count:
                return index
        return None

    def _pick_params(self, title, items, selected=0):
        normalized = []
        for label, detail in items:
            label = clip(label, 100).strip() or "继续"
            entry = {"label": label}
            detail = clip(detail or "", 200).strip()
            if detail:
                entry["detail"] = detail
            normalized.append(entry)
        params = {"title": clip(title, 100).strip() or "确认", "items": normalized}
        if normalized:
            try:
                selected = int(selected)
            except (TypeError, ValueError):
                selected = 0
            params["selected"] = min(max(selected, 0), len(normalized) - 1)
        return params

    def _wait_pending_confirmation(self, pick_params, title, count):
        token = _PendingConfirmation(pick_params, count, title)
        with self._render_lock:
            self._pending_confirm = token
            self._render_status_locked()
        self._log(f"确认对话框暂不可用，等待用户点击状态栏项：{title}")
        self._notify(f"需要确认：{title}。请点击状态栏中的「COS 等待确认」。")
        while not self.host.stop_event.is_set():
            if token.event.wait(0.2):
                return token.result
        return None

    def _confirm(self, title, items, selected=0):
        params = self._pick_params(title, items, selected)
        count = len(params["items"])
        try:
            result = self.host.request("winc/showPick", params)
            return self._interpret_pick(result, count)
        except HostStopped:
            return None
        except RpcError as error:
            if error.code in (_NO_INTERACTION, _ASK_BUSY):
                return self._wait_pending_confirmation(params, title, count)
            self._log(f"无法显示确认对话框：{error.message}")
            return None

    # -------------------------------------------------------- status bar click

    def _on_status_clicked(self, params):
        if not isinstance(params, dict) or params.get("id") != STATUS_ID:
            return
        thread = threading.Thread(
            target=self._handle_status_click, daemon=True, name="cos-status-click"
        )
        thread.start()

    def _handle_status_click(self):
        with self._render_lock:
            pending = self._pending_confirm
            task = self._task
            if pending is not None:
                if self._confirm_pick_open:
                    return
                self._confirm_pick_open = True
            else:
                if self._cancel_ask_open or task is None:
                    return
                self._cancel_ask_open = True

        if pending is not None:
            result = None
            resolve = True
            try:
                try:
                    result = self.host.request("winc/showPick", pending.pick_params)
                except HostStopped:
                    return
                except RpcError as error:
                    if error.code in (_NO_INTERACTION, _ASK_BUSY):
                        self._log("确认对话框暂时不可用，请再次点击状态栏项")
                        resolve = False
                    else:
                        self._log(f"无法显示确认对话框：{error.message}")
                        result = None
                if resolve:
                    with self._render_lock:
                        if self._pending_confirm is pending:
                            self._pending_confirm = None
                        self._render_status_locked()
                    pending.result = self._interpret_pick(result, pending.count)
                    pending.event.set()
            finally:
                with self._render_lock:
                    self._confirm_pick_open = False
            return

        try:
            kind = getattr(task, "kind", "upload") if task is not None else "upload"
            if kind == "download":
                title = "COS 下载"
                items = [
                    ("继续下载", "保持当前下载任务运行"),
                    ("取消下载", "不再开始新的下载，已下载的文件不回滚"),
                ]
            else:
                title = "COS 上传"
                items = [
                    ("继续上传", "保持当前任务运行"),
                    ("取消上传", "不再开始新的操作，已完成的不回滚"),
                ]
            params = self._pick_params(title, items)
            try:
                result = self.host.request("winc/showPick", params)
            except HostStopped:
                return
            except RpcError as error:
                if error.code in (_NO_INTERACTION, _ASK_BUSY):
                    self._log("无法显示取消确认，请再次点击状态栏项")
                else:
                    self._log(f"无法显示取消确认：{error.message}")
                return
            if self._interpret_pick(result, 2) == 1 and self._task is task:
                task.cancel_event.set()
                self._set_progress("COS 正在取消…", self._base_tooltip())
                self._log(
                    "用户请求取消当前下载" if kind == "download" else "用户请求取消当前上传"
                )
        finally:
            with self._render_lock:
                self._cancel_ask_open = False

    def _base_tooltip(self):
        with self._render_lock:
            if self._base_status is not None:
                return self._base_status[1]
        return ""

    # ------------------------------------------------------------- task setup

    def _apply_workspace(self, place):
        if not isinstance(place, dict):
            self.workspace_root = None
            self.workspace_remote = False
            return
        path = place.get("path")
        remote = place.get("remote")
        if isinstance(path, str) and path and remote is None:
            self.workspace_root = path
            self.workspace_remote = False
        else:
            self.workspace_root = None
            self.workspace_remote = remote is not None or path is None

    def handle_message(self, method, params):
        if method == "winc/initialize":
            settings = params.get("settings") if isinstance(params, dict) else {}
            self.settings = settings if isinstance(settings, dict) else {}
            self._apply_workspace(params.get("workspace") if isinstance(params, dict) else None)
            self._log(
                "插件已启动：工作区={}；保存后自动上传={}".format(
                    self.workspace_root or "（无本地工作区）",
                    "开" if self._auto_upload_enabled() else "关",
                )
            )
        elif method == "winc/settingsChanged":
            # Winc wraps the complete settings map: {"settings": {...}}.
            if isinstance(params, dict):
                was_enabled = self._auto_upload_enabled()
                wrapped = params.get("settings")
                if isinstance(wrapped, dict):
                    self.settings = wrapped
                elif "bucket" in params or "region" in params:
                    # Tolerate a bare settings object from other hosts/tests.
                    self.settings = params
                now_enabled = self._auto_upload_enabled()
                if was_enabled != now_enabled:
                    self._log(
                        "保存后自动上传：已" + ("开启" if now_enabled else "关闭")
                    )
                if not now_enabled:
                    self._cancel_auto_upload()
        elif method == "winc/workspaceChanged":
            self._apply_workspace(params)
            self._cancel_auto_upload()
        elif method == "winc/statusClicked":
            self._on_status_clicked(params)
        elif method == "winc/documentSaved":
            self._on_document_saved(params)
        elif method == "winc/action":
            if isinstance(params, dict) and params.get("action") == "upload":
                self._start_transfer()

    def _start_transfer(self):
        with self._task_lock:
            if self._task is not None and self._task.thread is not None and self._task.thread.is_alive():
                running = "下载" if getattr(self._task, "kind", "upload") == "download" else "上传"
                self._notify(f"正在{running}，请等待当前任务结束或点击状态栏进度取消后重试。")
                return
            root = self.workspace_root
            if not root:
                self._notify("请先打开一个本地工作区，再点击上传或下载。", error=True)
                return
            # Empty workspace (ignoring empty folders and OS metadata files) restores
            # the COS workspace folder; anything else follows the upload path.
            kind = "download" if workspace_is_empty(root) else "upload"
            settings_snapshot = copy.deepcopy(self.settings)
            task = _Task(kind)
            task.thread = threading.Thread(
                target=self._task_main,
                args=(task, root, settings_snapshot),
                daemon=True,
                name=f"cos-{kind}-task",
            )
            self._task = task
        if kind == "download":
            self._set_progress("COS 检查远端文件…", "正在检查配置与远端工作区…")
        else:
            self._set_progress("COS 检查变更中…", "正在检查配置与工作区…")
        task.thread.start()

    # ------------------------------------------------------- auto upload

    def _auto_upload_enabled(self):
        return self.settings.get("autoUpload") is True

    @staticmethod
    def _path_in_workspace(path, root):
        try:
            if not os.path.isabs(path):
                path = os.path.join(root, path)
            base = os.path.normcase(os.path.realpath(root))
            if not os.path.isdir(base):
                return False
            target = os.path.normcase(os.path.realpath(path))
            return os.path.commonpath([target, base]) == base
        except (OSError, ValueError):
            return False

    def _on_document_saved(self, params):
        if not isinstance(params, dict):
            return
        if not self._auto_upload_enabled():
            self._log("收到保存事件，但“保存后自动上传”未开启，已忽略")
            return
        if params.get("remote") is not None:
            self._log("收到保存事件，但文件位于远端主机，已忽略自动上传")
            return
        path = params.get("path")
        if not isinstance(path, str) or not path:
            self._log(
                "收到保存事件但路径为空，无法自动上传；请确认已在插件设置中批准"
                "「读取和写入当前工作区文件」权限，且保存的是工作区内的文件"
            )
            return
        root = self.workspace_root
        if not root or self.workspace_remote:
            self._log("当前不是本地工作区，已忽略保存触发的自动上传")
            return
        if not self._path_in_workspace(path, root):
            self._log(f"忽略工作区外文件的保存事件：{path}")
            return
        self._schedule_auto_upload(root)

    def _cancel_auto_timer_locked(self):
        timer = self._auto_timer
        self._auto_timer = None
        if timer is not None:
            timer.cancel()

    def _cancel_auto_upload(self):
        with self._auto_lock:
            self._cancel_auto_timer_locked()
            self._auto_generation += 1

    def _schedule_auto_upload(self, root):
        with self._auto_lock:
            self._cancel_auto_timer_locked()
            self._auto_generation += 1
            generation = self._auto_generation
            # Trigger immediately; no artificial debounce delay. Saves arriving
            # before the thread starts replace this timer, and saves arriving
            # while a task runs schedule a single follow-up after it finishes.
            timer = threading.Timer(
                0.0, self._auto_upload_fired, args=(generation, root)
            )
            timer.daemon = True
            self._auto_timer = timer
            timer.start()
        self._log("检测到工作区文件保存，立即自动上传（已有任务时结束后补传）")

    def _auto_upload_fired(self, generation, root):
        if self.host.stop_event.is_set():
            return
        with self._auto_lock:
            if generation != self._auto_generation:
                return
        if not self._auto_upload_enabled():
            return
        if self.workspace_root != root or self.workspace_remote or not root:
            return
        with self._task_lock:
            busy = (
                self._task is not None
                and self._task.thread is not None
                and self._task.thread.is_alive()
            )
            if not busy:
                settings_snapshot = copy.deepcopy(self.settings)
                task = _Task("upload", auto=True)
                task.thread = threading.Thread(
                    target=self._task_main,
                    args=(task, root, settings_snapshot),
                    daemon=True,
                    name="cos-auto-upload-task",
                )
                self._task = task
        if busy:
            # A manual/auto upload or download is running; try again shortly so
            # changes saved meanwhile are uploaded after the current task ends.
            with self._auto_lock:
                if generation != self._auto_generation or self.host.stop_event.is_set():
                    return
                timer = threading.Timer(
                    0.5, self._auto_upload_fired, args=(generation, root)
                )
                timer.daemon = True
                self._auto_timer = timer
                timer.start()
            return
        self._log("保存触发的自动上传开始")
        self._set_progress("COS 检查变更中…", "自动上传：正在检查配置与工作区…")
        task.thread.start()

    def _get_secret(self, key):
        label = {"secretId": "SecretId", "secretKey": "SecretKey"}.get(key, key)
        try:
            result = self.host.request("winc/getSecret", {"key": key})
        except HostStopped:
            raise OperationCanceled() from None
        except RpcError as error:
            raise ConfigError(f"无法读取机密设置 {label}（{error.message}）") from None
        if isinstance(result, dict) and isinstance(result.get("value"), str):
            return result["value"]
        return None

    def _task_main(self, task, root, settings_snapshot):
        kind = getattr(task, "kind", "upload")
        word = "下载" if kind == "download" else "上传"
        try:
            secret_id = self._get_secret("secretId")
            secret_key = self._get_secret("secretKey")
            config = build_config(
                settings_snapshot,
                {"secretId": secret_id, "secretKey": secret_key},
                root,
            )
            if kind == "download":
                self._log(
                    "配置已就绪：目标 {}；操作=下载；并发={}".format(
                        config.target.display(), config.concurrency
                    )
                )
            else:
                self._log(
                    "配置已就绪：目标 {}；操作=上传；镜像模式={}，冲突策略={}，并发={}".format(
                        config.target.display(),
                        "开" if config.mirror_deletes else "关",
                        config.conflict_policy,
                        config.concurrency,
                    )
                )
            callbacks = EngineCallbacks(
                progress=self._set_progress,
                confirm=self._confirm,
                cancel_event=task.cancel_event,
            )
            state_dir = self._state_dir or default_state_dir()
            store = StateStore(state_dir, root, config.target)
            if (
                kind != "download"
                and not getattr(task, "auto", False)
                and store.download_incomplete()
                and not workspace_is_empty(root)
            ):
                message = (
                    "上次下载未完成，工作区中已有文件。请先清空工作区文件夹，"
                    "再点击按钮重新下载。"
                )
                self._log(f"上传未开始：{message}")
                self._notify(f"COS 上传未开始：{message}", error=True)
                return
            client = self._client_factory(config)
            if kind == "download":
                engine = DownloadEngine(
                    workspace_root=root,
                    config=config,
                    client=client,
                    store=store,
                    callbacks=callbacks,
                    logger=self._log,
                )
                result = engine.run()
                message, is_error = format_download_notification(result)
            else:
                engine = SyncEngine(
                    workspace_root=root,
                    config=config,
                    client=client,
                    store=store,
                    callbacks=callbacks,
                    logger=self._log,
                )
                result = engine.run()
                message, is_error = format_result_notification(result)
            if getattr(task, "auto", False):
                problematic = bool(
                    result.fatal
                    or result.failed
                    or result.conflicts
                    or result.backup_warning
                )
                changed = any(
                    (
                        result.added,
                        result.updated,
                        result.moved,
                        result.deleted,
                        result.adopted,
                    )
                ) and not result.canceled and not result.declined
                if changed and message.startswith("COS 上传完成"):
                    message = "COS 自动上传" + message[len("COS 上传") :]
                if problematic or changed:
                    self._notify(message, error=is_error)
            else:
                self._notify(message, error=is_error)
        except ConfigError as error:
            self._notify(
                f"COS {word}配置有误：{error}。请前往「设置 → 插件」检查配置。",
                error=True,
            )
        except LockBusyError as error:
            self._notify(f"COS {word}未开始：{error}。", error=True)
        except StateError as error:
            self._notify(f"COS {word}失败：{error}", error=True)
        except OperationCanceled:
            self._notify(f"COS {word}已取消。")
        except HostStopped:
            pass
        except Exception as error:  # pragma: no cover - defensive last resort
            self._log(f"内部错误：{type(error).__name__}: {error}")
            self._log(traceback.format_exc())
            self._notify(
                f"COS {word}失败：内部错误（{type(error).__name__}）。详情见插件日志。",
                error=True,
            )
        finally:
            with self._task_lock:
                if self._task is task:
                    self._task = None
            self._clear_status()
            task.done.set()

    def shutdown(self):
        self._cancel_auto_upload()
        with self._task_lock:
            task = self._task
        if task is not None:
            task.cancel_event.set()


def main(argv=None):
    reader = sys.stdin.buffer
    writer = sys.stdout.buffer
    host = WincHost(reader, writer)
    runtime = PluginRuntime(host)
    host.on_message = runtime.handle_message
    host._log = runtime._log
    try:
        host.read_loop()
    finally:
        runtime.shutdown()
    return 0
