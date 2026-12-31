"""Validated plugin configuration and COS target helpers."""

from __future__ import annotations

import os
import re
import unicodedata
from dataclasses import dataclass, field

from .errors import ConfigError
from .excludes import DEFAULT_EXCLUDE_TEXT, parse_excludes

RESERVED_DIR = ".winc-cos-upload"
RESERVED_STATE_REL = RESERVED_DIR + "/state.json"

_BUCKET_RE = re.compile(r"^[a-z0-9][a-z0-9-]*-[0-9]+$")
_REGION_RE = re.compile(r"^[a-z0-9][a-z0-9-]*$")


@dataclass(frozen=True)
class Target:
    region: str
    bucket: str
    prefix: str

    def as_dict(self):
        return {"region": self.region, "bucket": self.bucket, "prefix": self.prefix}

    def canonical(self):
        return f"{self.region}\n{self.bucket}\n{self.prefix}"

    def display(self):
        base = f"{self.bucket}.cos.{self.region}.myqcloud.com"
        return f"{base}/{self.prefix}" if self.prefix else base


@dataclass
class PluginConfig:
    target: Target
    mirror_deletes: bool = True
    conflict_policy: str = "skip"
    exclude: object = None
    concurrency: int = 4
    secret_id: str = field(default="", repr=False)
    secret_key: str = field(default="", repr=False)

    def state_key(self):
        return remote_state_key(self.target)


def normalize_prefix(value):
    """Normalize the optional parent prefix configured by the user."""
    if not isinstance(value, str):
        raise ConfigError("父级前缀必须是文本")
    if any(ord(char) < 32 or ord(char) == 127 for char in value):
        raise ConfigError("父级前缀不能包含控制字符")
    if "\\" in value:
        raise ConfigError("父级前缀必须使用 / 作为分隔符，不能包含反斜杠")
    prefix = value.lstrip("/")
    if not prefix:
        return ""
    if not prefix.endswith("/"):
        prefix += "/"
    segments = prefix[:-1].split("/")
    for segment in segments:
        if segment == "":
            raise ConfigError("父级前缀不能包含连续的 //")
        if segment in (".", ".."):
            raise ConfigError("父级前缀不能包含 . 或 .. 路径段")
    return prefix


def workspace_folder_name(workspace_root):
    """Return the COS folder name derived from the workspace directory."""
    if not isinstance(workspace_root, str) or not workspace_root:
        raise ConfigError("当前工作区不是本地目录")
    name = os.path.basename(os.path.normpath(workspace_root))
    if not name:
        raise ConfigError("无法从工作区路径确定文件夹名，请打开具体的工作区文件夹")
    name = unicodedata.normalize("NFC", name)
    if name in (".", "..") or "\\" in name or any(
        ord(char) < 32 or ord(char) == 127 for char in name
    ):
        raise ConfigError(
            "工作区文件夹名不能用作 COS 目录名，请重命名工作区文件夹后再上传"
        )
    return name


def workspace_prefix(parent_prefix, workspace_root):
    """Effective prefix: ``<parent prefix><workspace folder>/``."""
    return normalize_prefix(parent_prefix) + workspace_folder_name(workspace_root) + "/"


def remote_state_key(target):
    return target.prefix + RESERVED_STATE_REL


def _number(settings, key, default, errors):
    if key not in settings or settings[key] is None:
        return default
    value = settings[key]
    if isinstance(value, bool):
        errors.append(f"设置项 {key} 必须是整数")
        return default
    if isinstance(value, int):
        return value
    if isinstance(value, float) and value.is_integer():
        return int(value)
    errors.append(f"设置项 {key} 必须是整数")
    return default


def _boolean(settings, key, default, errors):
    if key not in settings or settings[key] is None:
        return default
    value = settings[key]
    if not isinstance(value, bool):
        errors.append(f"设置项 {key} 必须是布尔值")
        return default
    return value


def _secret(secrets, key, label, errors):
    value = (secrets or {}).get(key)
    if value is None:
        errors.append(f"缺少 {label}（请在「设置 → 插件」中填写）")
        return ""
    if not isinstance(value, str) or not value.strip():
        errors.append(f"{label} 不能为空")
        return ""
    return value.strip()


def build_config(settings, secrets, workspace_root):
    """Validate settings and secrets; raise ConfigError listing every problem."""
    if not isinstance(settings, dict):
        raise ConfigError("插件设置不可用")
    errors = []

    bucket = settings.get("bucket", "")
    if not isinstance(bucket, str) or not bucket.strip():
        errors.append("缺少存储桶（Bucket）")
        bucket = ""
    else:
        bucket = bucket.strip()
        if not _BUCKET_RE.match(bucket):
            errors.append("存储桶名称格式无效，必须包含 APPID，例如 my-docs-1250000000")

    region = settings.get("region", "")
    if not isinstance(region, str) or not region.strip():
        errors.append("缺少地域（Region）")
        region = ""
    else:
        region = region.strip().lower()
        if not _REGION_RE.match(region):
            errors.append("地域格式无效，例如 ap-guangzhou")

    prefix = ""
    raw_prefix = settings.get("prefix", "")
    try:
        prefix = normalize_prefix(raw_prefix)
    except ConfigError as error:
        errors.append(str(error))

    mirror_deletes = _boolean(settings, "mirrorDeletes", True, errors)

    policy = settings.get("conflictPolicy", "skip")
    if policy is None:
        policy = "skip"
    if policy not in ("skip", "localWins"):
        errors.append("冲突策略只能是 skip 或 localWins")
        policy = "skip"

    exclude_text = settings.get("exclude", DEFAULT_EXCLUDE_TEXT)
    if exclude_text is None:
        exclude_text = DEFAULT_EXCLUDE_TEXT
    exclude = None
    try:
        exclude = parse_excludes(exclude_text)
    except ConfigError as error:
        errors.append(str(error))

    concurrency = _number(settings, "concurrency", 4, errors)
    if not isinstance(concurrency, int) or not 1 <= concurrency <= 8:
        errors.append("并发数必须在 1 到 8 之间")
        concurrency = 4

    secret_id = _secret(secrets, "secretId", "SecretId", errors)
    secret_key = _secret(secrets, "secretKey", "SecretKey", errors)

    folder = None
    if not isinstance(workspace_root, str) or not workspace_root:
        errors.append("当前工作区不是本地目录")
    elif not os.path.isdir(workspace_root):
        errors.append("当前工作区目录不存在或无法访问")
    else:
        if os.path.lexists(os.path.join(workspace_root, RESERVED_DIR)):
            errors.append(
                "工作区包含保留目录 .winc-cos-upload，请先重命名或移除后再上传"
            )
        try:
            folder = workspace_folder_name(workspace_root)
        except ConfigError as error:
            errors.append(str(error))

    if errors:
        raise ConfigError("；".join(errors))

    # The workspace folder is always part of the COS key, under the optional
    # parent prefix: e.g. workspace "xs" + prefix "backup/" -> "backup/xs/".
    effective_prefix = prefix + folder + "/"
    return PluginConfig(
        target=Target(region=region, bucket=bucket, prefix=effective_prefix),
        mirror_deletes=mirror_deletes,
        conflict_policy=policy,
        exclude=exclude,
        concurrency=concurrency,
        secret_id=secret_id,
        secret_key=secret_key,
    )
