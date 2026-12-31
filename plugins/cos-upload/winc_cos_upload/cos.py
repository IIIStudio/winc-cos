"""Minimal Tencent COS XML API client built on the Python standard library.

It implements the operations the plugin needs: object HEAD/GET/PUT/DELETE,
multipart upload, server-side copy (simple and multipart) and the remote
manifest backup.  Requests use COS's q-sign-algorithm=sha1 request signature.
"""

from __future__ import annotations

import hashlib
import hmac
import http.client
import os
import random
import socket
import ssl
import tempfile
import time
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from urllib.parse import quote, urlsplit

from .crc64 import Crc64
from .errors import (
    CosError,
    CosNetworkError,
    CosProtocolError,
    CosVerificationError,
    FileChangedError,
    OperationCanceled,
)

_COPY_LIMIT = 5 * 1024 ** 3
_MAX_PARTS = 10000
_MAX_RESPONSE = 32 * 1024 * 1024
_READ_CHUNK = 1024 * 1024

_FATAL_CODES = {
    "AccessDenied",
    "InvalidAccessKeyId",
    "SignatureDoesNotMatch",
    "NoSuchBucket",
    "InvalidBucketName",
    "AuthorizationHeaderMalformed",
    "RequestTimeTooSkewed",
    "InvalidSecretId",
    "InvalidAccessKey",
    "Unauthorized",
}
_RETRYABLE_CODES = {
    "InternalError",
    "SlowDown",
    "RequestTimeout",
    "ServiceUnavailable",
    "OperationAborted",
}


def _quote(value, safe="-_.~"):
    return quote(str(value), safe=safe, encoding="utf-8", errors="strict")


@dataclass(frozen=True)
class RetryPolicy:
    retries: int = 3
    base_delay: float = 1.0
    max_delay: float = 30.0


@dataclass
class RemoteObject:
    size: int
    etag: str = None
    crc64: str = None
    sha256: str = None

    def state_dict(self):
        result = {"size": self.size}
        if self.etag:
            result["etag"] = self.etag
        if self.crc64:
            result["crc64"] = self.crc64
        return result


@dataclass
class ListedObject:
    key: str
    size: int
    etag: str = None


@dataclass
class CosResponse:
    status: int
    headers: dict
    body: bytes


def _local_name(tag):
    return tag.rsplit("}", 1)[-1] if isinstance(tag, str) else ""


def _xml_root(data):
    if not data:
        return None
    # COS XML responses never contain a DTD; refusing one avoids entity
    # expansion tricks from a malformed or tampered response.
    upper = bytes(data).upper()
    if b"<!DOCTYPE" in upper or b"<!ENTITY" in upper:
        return None
    try:
        return ET.fromstring(data)
    except ET.ParseError:
        return None


def _xml_text(root, name):
    if root is None:
        return None
    for element in root.iter():
        if _local_name(element.tag) == name and element.text is not None:
            return element.text.strip()
    return None


def _xml_error_fields(data):
    root = _xml_root(data)
    if root is None or _local_name(root.tag) != "Error":
        return None
    fields = {}
    for child in root:
        fields[_local_name(child.tag)] = (child.text or "").strip()
    return fields.get("Code", ""), fields.get("Message", ""), fields.get("RequestId", "")


def _is_fatal(status, code):
    return status in (401, 403) or code in _FATAL_CODES


def _is_retryable(status, code):
    if code in _RETRYABLE_CODES:
        return True
    return status == 429 or (status is not None and status >= 500)


class CosClient:
    def __init__(
        self,
        region,
        bucket,
        secret_id,
        secret_key,
        *,
        scheme="https",
        endpoint=None,
        timeout=60.0,
        retry=None,
        part_size=8 * 1024 * 1024,
        copy_threshold=_COPY_LIMIT,
        copy_part_size=64 * 1024 * 1024,
        logger=None,
    ):
        self.region = region
        self.bucket = bucket
        self._secret_id = secret_id
        self._secret_key = secret_key
        self.scheme = scheme
        self.endpoint = (endpoint or f"{bucket}.cos.{region}.myqcloud.com").lower()
        parsed = urlsplit("//" + self.endpoint)
        if not parsed.hostname:
            raise ValueError("无效的 COS endpoint")
        self._connect_host = parsed.hostname
        self._connect_port = parsed.port
        self.timeout = float(timeout)
        self.retry_policy = retry or RetryPolicy()
        if part_size < 1 or copy_part_size < 1 or copy_threshold < 0:
            raise ValueError("分片参数必须为正数")
        self.part_size = int(part_size)
        self.copy_threshold = int(copy_threshold)
        self.copy_part_size = int(copy_part_size)
        self._logger = logger
        self._ssl_context = ssl.create_default_context() if scheme == "https" else None

    # ------------------------------------------------------------------ signing

    def _build_authorization(self, method, key, query, headers, now=None, expire=600):
        """Return the COS Authorization header value.

        ``headers`` must be exactly the headers that will be sent (lower-case
        names, without Authorization).  The canonical path is the decoded
        object path ``/<key>``; query values and header values are percent
        encoded with ``-_.~`` kept as-is, matching the official SDK.
        """
        path = "/" + key
        canonical_query = []
        for name in sorted(query):
            value = "" if query[name] is None else str(query[name])
            canonical_query.append((_quote(name.lower()), _quote(value)))
        canonical_query.sort(key=lambda pair: pair[0])
        query_string = "&".join(f"{name}={value}" for name, value in canonical_query)
        param_list = ";".join(name for name, _ in canonical_query)

        canonical_headers = []
        for name, value in headers.items():
            lower = name.lower()
            if lower == "authorization":
                continue
            canonical_headers.append((_quote(lower), _quote(value)))
        canonical_headers.sort(key=lambda pair: pair[0])
        header_string = "&".join(f"{name}={value}" for name, value in canonical_headers)
        header_list = ";".join(name for name, _ in canonical_headers)

        sign_time = int(time.time() if now is None else now)
        window = f"{sign_time - 60};{sign_time + expire}"
        http_string = f"{method.lower()}\n{path}\n{query_string}\n{header_string}\n"
        sha1 = hashlib.sha1(http_string.encode("utf-8")).hexdigest()
        string_to_sign = f"sha1\n{window}\n{sha1}\n"
        sign_key = hmac.new(
            self._secret_key.encode("utf-8"), window.encode("utf-8"), hashlib.sha1
        ).hexdigest()
        signature = hmac.new(
            sign_key.encode("utf-8"), string_to_sign.encode("utf-8"), hashlib.sha1
        ).hexdigest()
        return (
            "q-sign-algorithm=sha1"
            f"&q-ak={_quote(self._secret_id)}"
            f"&q-sign-time={window}"
            f"&q-key-time={window}"
            f"&q-header-list={header_list}"
            f"&q-url-param-list={param_list}"
            f"&q-signature={signature}"
        )

    # ------------------------------------------------------------------- HTTP

    @staticmethod
    def _encode_query(query):
        if not query:
            return ""
        parts = []
        for name in sorted(query):
            value = "" if query[name] is None else str(query[name])
            parts.append(f"{_quote(name)}={_quote(value)}")
        return "&".join(parts)

    def _new_connection(self, timeout):
        if self.scheme == "https":
            return http.client.HTTPSConnection(
                self._connect_host,
                self._connect_port,
                timeout=timeout or self.timeout,
                context=self._ssl_context,
            )
        return http.client.HTTPConnection(
            self._connect_host, self._connect_port, timeout=timeout or self.timeout
        )

    def _prepare_request(self, method, key, query, headers, body):
        full_headers = {}
        for name, value in (headers or {}).items():
            full_headers[name.lower()] = str(value)
        full_headers["host"] = self.endpoint
        if body is not None:
            if isinstance(body, str):
                body = body.encode("utf-8")
            full_headers["content-length"] = str(len(body))
        full_headers["authorization"] = self._build_authorization(
            method, key, query, full_headers
        )
        encoded_path = "/" + _quote(key, safe="/-_.~")
        query_string = self._encode_query(query)
        target = encoded_path + ("?" + query_string if query_string else "")
        return target, full_headers, body

    def _request_once(self, method, key, *, query=None, headers=None, body=None, timeout=None):
        query = query or {}
        target, full_headers, body = self._prepare_request(
            method, key, query, headers, body
        )
        connection = None
        try:
            connection = self._new_connection(timeout)
            connection.request(method, target, body=body, headers=full_headers)
            response = connection.getresponse()
            status = response.status
            response_headers = {name.lower(): value for name, value in response.getheaders()}
            data = response.read(_MAX_RESPONSE + 1)
            if len(data) > _MAX_RESPONSE:
                raise CosError("COS 响应超过大小上限", retryable=False)
        except CosError:
            raise
        except (OSError, ssl.SSLError, socket.timeout, http.client.HTTPException) as error:
            raise CosNetworkError(f"访问 COS 失败：{error}") from None
        finally:
            if connection is not None:
                try:
                    connection.close()
                except OSError:
                    pass
        return CosResponse(status=status, headers=response_headers, body=data)

    def _service_error(self, status, code, message, request_id, *, body_text=None):
        code = code or "UnknownError"
        request_id = request_id or None
        detail = f"COS 错误 {code}（HTTP {status}）"
        if message:
            detail += f"：{message}"
        if request_id:
            detail += f"（RequestId: {request_id}）"
        return CosError(
            detail,
            code=code,
            status=status,
            request_id=request_id,
            retryable=_is_retryable(status, code),
            fatal=_is_fatal(status, code),
        )

    def _error_from_response(self, response, method=None, key=None):
        fields = _xml_error_fields(response.body)
        if fields is not None:
            code, message, request_id = fields
            request_id = request_id or response.headers.get("x-cos-request-id")
            return self._service_error(response.status, code, message, request_id)
        defaults = {
            400: ("BadRequest", "请求无效"),
            401: ("Unauthorized", "未授权"),
            403: ("AccessDenied", "拒绝访问"),
            404: ("NoSuchKey", "对象或资源不存在"),
            405: ("MethodNotAllowed", "方法不被允许"),
            409: ("Conflict", "请求冲突"),
            429: ("SlowDown", "请求过于频繁"),
            500: ("InternalError", "COS 内部错误"),
            503: ("ServiceUnavailable", "COS 服务暂时不可用"),
        }
        code, message = defaults.get(response.status, ("HttpError", "COS 请求失败"))
        request_id = response.headers.get("x-cos-request-id")
        return self._service_error(response.status, code, message, request_id)

    def _raise_for_status(self, response, method=None, key=None):
        if not 200 <= response.status < 300:
            raise self._error_from_response(response, method, key)

    def _raise_if_error_body(self, response):
        fields = _xml_error_fields(response.body)
        if fields is not None:
            code, message, request_id = fields
            request_id = request_id or response.headers.get("x-cos-request-id")
            raise self._service_error(response.status, code, message, request_id)
        return _xml_root(response.body)

    def _log(self, message):
        if self._logger is not None:
            self._logger(message)

    def _retry(self, operation, cancel_event, description):
        policy = self.retry_policy
        attempts = max(0, int(policy.retries)) + 1
        last_error = None
        for attempt in range(attempts):
            if cancel_event is not None and cancel_event.is_set():
                raise OperationCanceled()
            try:
                return operation()
            except CosError as error:
                last_error = error
                if not error.retryable or attempt + 1 >= attempts:
                    raise
                delay = min(policy.max_delay, policy.base_delay * (2 ** attempt))
                delay *= random.uniform(0.5, 1.0)
                remaining = attempts - attempt - 1
                self._log(
                    f"{description} 失败（{error}），{delay:.2f} 秒后重试，剩余 {remaining} 次"
                )
                if cancel_event is not None:
                    if cancel_event.wait(delay):
                        raise OperationCanceled()
                elif delay > 0:
                    time.sleep(delay)
        raise last_error

    def close(self):
        # Requests use short-lived connections; nothing persistent to close.
        return None

    # ---------------------------------------------------------- object methods

    @staticmethod
    def _remote_from_headers(headers):
        raw_size = headers.get("content-length")
        try:
            size = int(raw_size)
        except (TypeError, ValueError):
            raise CosProtocolError("COS 响应缺少 Content-Length") from None
        return RemoteObject(
            size=size,
            etag=headers.get("etag"),
            crc64=headers.get("x-cos-hash-crc64ecma"),
            sha256=headers.get("x-cos-meta-sha256"),
        )

    def head_object(self, key, cancel_event=None):
        def attempt():
            response = self._request_once("HEAD", key)
            if response.status == 404:
                return None
            if not 200 <= response.status < 300:
                raise self._error_from_response(response, "HEAD", key)
            return self._remote_from_headers(response.headers)

        return self._retry(attempt, cancel_event, f"查询对象 {key}")

    def _head_required(self, key):
        response = self._request_once("HEAD", key)
        if response.status == 404:
            raise CosVerificationError(f"校验失败：对象 {key} 不存在")
        if not 200 <= response.status < 300:
            raise self._error_from_response(response, "HEAD", key)
        return self._remote_from_headers(response.headers)

    def get_object(self, key, cancel_event=None):
        def attempt():
            response = self._request_once("GET", key)
            if response.status == 404:
                fields = _xml_error_fields(response.body)
                if fields is not None:
                    code, message, request_id = fields
                    if code and code not in ("NoSuchKey",):
                        raise self._service_error(
                            response.status,
                            code,
                            message,
                            request_id or response.headers.get("x-cos-request-id"),
                        )
                return None
            if not 200 <= response.status < 300:
                raise self._error_from_response(response, "GET", key)
            return response.body

        return self._retry(attempt, cancel_event, f"读取对象 {key}")

    def put_bytes(self, key, data, content_type="application/json", cancel_event=None):
        if isinstance(data, str):
            data = data.encode("utf-8")

        def attempt():
            response = self._request_once(
                "PUT", key, headers={"content-type": content_type}, body=data
            )
            if not 200 <= response.status < 300:
                raise self._error_from_response(response, "PUT", key)
            return response

        return self._retry(attempt, cancel_event, f"写入对象 {key}")

    def delete_object(self, key, cancel_event=None):
        def attempt():
            response = self._request_once("DELETE", key)
            if response.status in (200, 204, 404):
                return
            raise self._error_from_response(response, "DELETE", key)

        return self._retry(attempt, cancel_event, f"删除对象 {key}")

    # -------------------------------------------------------------- uploads

    def _read_local_snapshot(self, path, expected_size, expected_sha256):
        try:
            with open(path, "rb") as handle:
                data = handle.read()
        except OSError as error:
            raise FileChangedError(f"无法读取本地文件：{error}") from None
        if len(data) != expected_size or hashlib.sha256(data).hexdigest() != expected_sha256:
            raise FileChangedError("文件在扫描后已变化，需要重新上传")
        crc = Crc64().update(data).digest()
        return data, crc

    @staticmethod
    def _verify_remote(remote, expected_sha256, expected_size, expected_crc):
        if remote is None:
            raise CosVerificationError("校验失败：COS 中找不到刚上传的对象")
        if remote.size != expected_size:
            raise CosVerificationError(
                f"校验失败：对象大小不一致（本地 {expected_size}，COS {remote.size}）"
            )
        if remote.sha256 != expected_sha256:
            raise CosVerificationError("校验失败：对象 SHA-256 元数据与本地内容不一致")
        if remote.crc64 is None:
            raise CosVerificationError("校验失败：COS 未返回 CRC64")
        if remote.crc64 != str(expected_crc):
            raise CosVerificationError("校验失败：对象 CRC64 与本地内容不一致")

    def _put_small(self, key, local_path, expected_sha256, expected_size, cancel_event):
        data, crc = self._read_local_snapshot(local_path, expected_size, expected_sha256)

        def attempt():
            if cancel_event is not None and cancel_event.is_set():
                raise OperationCanceled()
            response = self._request_once(
                "PUT",
                key,
                headers={"x-cos-meta-sha256": expected_sha256},
                body=data,
            )
            if not 200 <= response.status < 300:
                raise self._error_from_response(response, "PUT", key)
            remote = self._head_required(key)
            self._verify_remote(remote, expected_sha256, expected_size, crc)
            return remote

        return self._retry(attempt, cancel_event, f"上传对象 {key}")

    def _effective_part_size(self, total_size, preferred):
        part_size = preferred
        if total_size <= 0:
            return max(1, part_size)
        if (total_size + part_size - 1) // part_size > _MAX_PARTS:
            needed = (total_size + _MAX_PARTS - 1) // _MAX_PARTS
            mib = 1024 * 1024
            part_size = ((needed + mib - 1) // mib) * mib
        return part_size

    def _initiate_multipart(self, key, metadata, cancel_event):
        def initiate():
            if cancel_event is not None and cancel_event.is_set():
                raise OperationCanceled()
            response = self._request_once(
                "POST", key, query={"uploads": ""}, headers=metadata, body=b""
            )
            if not 200 <= response.status < 300:
                raise self._error_from_response(response, "POST", key)
            root = self._raise_if_error_body(response)
            upload_id = _xml_text(root, "UploadId")
            if not upload_id:
                raise CosProtocolError("COS 未返回分片上传 UploadId")
            return upload_id

        return self._retry(initiate, cancel_event, f"初始化分片上传 {key}")

    def _abort_multipart(self, key, upload_id):
        if not upload_id:
            return
        try:
            self._request_once("DELETE", key, query={"uploadId": upload_id})
        except Exception:
            pass

    def _complete_multipart(
        self,
        key,
        upload_id,
        parts,
        *,
        cancel_event,
        verify,
    ):
        root = ET.Element("CompleteMultipartUpload")
        for number, etag in parts:
            part = ET.SubElement(root, "Part")
            ET.SubElement(part, "PartNumber").text = str(number)
            ET.SubElement(part, "ETag").text = etag
        body = ET.tostring(root, encoding="utf-8", xml_declaration=False)

        def attempt():
            if cancel_event is not None and cancel_event.is_set():
                raise OperationCanceled()
            try:
                response = self._request_once(
                    "POST",
                    key,
                    query={"uploadId": upload_id},
                    headers={"content-type": "application/xml"},
                    body=body,
                )
                if not 200 <= response.status < 300:
                    raise self._error_from_response(response, "POST", key)
                self._raise_if_error_body(response)
            except CosError as error:
                if error.code == "NoSuchUpload":
                    # A retried Complete may hit NoSuchUpload when the first
                    # attempt actually succeeded but its reply was lost.
                    try:
                        remote = self._head_required(key)
                        verify(remote)
                        return remote
                    except CosVerificationError:
                        pass
                raise
            remote = self._head_required(key)
            try:
                verify(remote)
            except CosVerificationError as error:
                # The multipart upload is already complete; retrying Complete
                # cannot repair the object.
                error.retryable = False
                raise
            return remote

        return self._retry(attempt, cancel_event, f"合并分片 {key}")

    def _put_multipart(self, key, local_path, expected_sha256, expected_size, cancel_event):
        part_size = self._effective_part_size(expected_size, self.part_size)
        upload_id = self._initiate_multipart(
            key, {"x-cos-meta-sha256": expected_sha256}, cancel_event
        )
        completed = False
        parts = []
        whole_sha = hashlib.sha256()
        whole_crc = Crc64()
        try:
            try:
                handle = open(local_path, "rb")
            except OSError as error:
                raise FileChangedError(f"无法读取本地文件：{error}") from None
            with handle:
                total_parts = (
                    (expected_size + part_size - 1) // part_size if expected_size else 0
                )
                # A zero-size file never reaches multipart, but keep this safe.
                if total_parts == 0:
                    raise FileChangedError("文件在扫描后变为空文件")
                total_read = 0
                for part_number in range(1, total_parts + 1):
                    if cancel_event is not None and cancel_event.is_set():
                        raise OperationCanceled()
                    offset = (part_number - 1) * part_size
                    length = min(part_size, expected_size - offset)
                    try:
                        handle.seek(offset)
                        data = handle.read(length)
                    except OSError as error:
                        raise FileChangedError(f"无法读取本地文件：{error}") from None
                    if len(data) != length:
                        raise FileChangedError("文件在扫描后变小或结构已变化")
                    total_read += len(data)
                    whole_sha.update(data)
                    whole_crc.update(data)
                    part_crc = Crc64().update(data).digest()

                    def upload_part(data=data, part_number=part_number, part_crc=part_crc):
                        if cancel_event is not None and cancel_event.is_set():
                            raise OperationCanceled()
                        response = self._request_once(
                            "PUT",
                            key,
                            query={"partNumber": part_number, "uploadId": upload_id},
                            body=data,
                        )
                        if not 200 <= response.status < 300:
                            raise self._error_from_response(response, "PUT", key)
                        etag = response.headers.get("etag")
                        if not etag:
                            raise CosProtocolError("上传分片后 COS 未返回 ETag")
                        remote_crc = response.headers.get("x-cos-hash-crc64ecma")
                        if remote_crc is not None and remote_crc != str(part_crc):
                            raise CosVerificationError("分片 CRC64 校验失败")
                        return etag

                    etag = self._retry(
                        upload_part,
                        cancel_event,
                        f"上传分片 {part_number}/{total_parts} {key}",
                    )
                    parts.append((part_number, etag))

                if cancel_event is not None and cancel_event.is_set():
                    raise OperationCanceled()
                if total_read != expected_size or whole_sha.hexdigest() != expected_sha256:
                    raise FileChangedError("文件内容在分片上传期间发生变化")

            actual_crc = whole_crc.digest()

            def verify(remote):
                self._verify_remote(remote, expected_sha256, expected_size, actual_crc)

            remote = self._complete_multipart(
                key, upload_id, parts, cancel_event=cancel_event, verify=verify
            )
            completed = True
            return remote
        finally:
            if not completed:
                self._abort_multipart(key, upload_id)

    def put_file(self, key, local_path, expected_sha256, expected_size, cancel_event=None):
        """Upload a local file and verify the object stored in COS."""
        if expected_size <= self.part_size:
            return self._put_small(
                key, local_path, expected_sha256, expected_size, cancel_event
            )
        return self._put_multipart(
            key, local_path, expected_sha256, expected_size, cancel_event
        )

    # ------------------------------------------------------- listing/download

    def list_objects(self, prefix, cancel_event=None):
        """List every object under ``prefix`` (paginated, 1000 keys per request)."""
        prefix = prefix or ""
        objects = []
        marker = None
        previous_marker = None
        while True:
            if cancel_event is not None and cancel_event.is_set():
                raise OperationCanceled()
            query = {"prefix": prefix, "max-keys": "1000"}
            if marker:
                query["marker"] = marker

            def page(query=query):
                response = self._request_once("GET", "", query=query)
                if not 200 <= response.status < 300:
                    raise self._error_from_response(response, "GET", prefix)
                root = self._raise_if_error_body(response)
                if root is None or _local_name(root.tag) != "ListBucketResult":
                    raise CosProtocolError("COS 列举对象响应格式无效")
                entries = []
                truncated = False
                next_marker = None
                for child in root:
                    tag = _local_name(child.tag)
                    if tag == "Contents":
                        key = None
                        size = 0
                        etag = None
                        for field in child:
                            name = _local_name(field.tag)
                            if name == "Key":
                                key = field.text or ""
                            elif name == "Size":
                                try:
                                    size = int((field.text or "0").strip())
                                except ValueError:
                                    size = 0
                            elif name == "ETag":
                                etag = (field.text or "").strip() or None
                        if key is not None:
                            entries.append(ListedObject(key=key, size=size, etag=etag))
                    elif tag == "IsTruncated":
                        truncated = (child.text or "").strip().lower() == "true"
                    elif tag == "NextMarker":
                        next_marker = (child.text or "").strip() or None
                return entries, truncated, next_marker

            entries, truncated, next_marker = self._retry(
                page, cancel_event, f"列举前缀 {prefix}"
            )
            objects.extend(entries)
            if not truncated:
                break
            marker = next_marker or (entries[-1].key if entries else None)
            if not marker or marker == previous_marker:
                raise CosProtocolError("COS 列举对象的分页标记未前进")
            previous_marker = marker
        return objects

    def download_file(self, key, destination, cancel_event=None, on_progress=None):
        """Stream an object to ``destination`` atomically and verify length/CRC64.

        Existing destination files are never overwritten (FileExistsError).
        The temporary file is removed on failure or cancellation.
        """
        directory = os.path.dirname(os.path.abspath(destination)) or "."

        def attempt():
            if cancel_event is not None and cancel_event.is_set():
                raise OperationCanceled()
            if os.path.lexists(destination):
                raise FileExistsError(destination)
            target, full_headers, _ = self._prepare_request("GET", key, {}, None, None)
            connection = None
            temp_path = None
            try:
                try:
                    connection = self._new_connection(None)
                    connection.request("GET", target, headers=full_headers)
                    response = connection.getresponse()
                except (OSError, ssl.SSLError, socket.timeout, http.client.HTTPException) as error:
                    raise CosNetworkError(f"访问 COS 失败：{error}") from None
                status = response.status
                response_headers = {
                    name.lower(): value for name, value in response.getheaders()
                }
                if not 200 <= status < 300:
                    try:
                        error_body = response.read(1024 * 1024)
                    except Exception:
                        error_body = b""
                    raise self._error_from_response(
                        CosResponse(status=status, headers=response_headers, body=error_body),
                        "GET",
                        key,
                    )
                raw_length = response_headers.get("content-length")
                expected_size = None
                if raw_length is not None:
                    try:
                        expected_size = int(raw_length)
                    except ValueError:
                        expected_size = None
                expected_crc = response_headers.get("x-cos-hash-crc64ecma")
                fd, temp_path = tempfile.mkstemp(prefix=".winc-cos-download-", dir=directory)
                total = 0
                crc = Crc64()
                with os.fdopen(fd, "wb") as handle:
                    while True:
                        if cancel_event is not None and cancel_event.is_set():
                            raise OperationCanceled()
                        try:
                            chunk = response.read(1024 * 1024)
                        except (OSError, ssl.SSLError, socket.timeout, http.client.HTTPException) as error:
                            raise CosNetworkError(
                                f"下载对象 {key} 时网络中断：{error}"
                            ) from None
                        if not chunk:
                            break
                        handle.write(chunk)
                        total += len(chunk)
                        crc.update(chunk)
                        if on_progress is not None:
                            on_progress(total)
                    handle.flush()
                if expected_size is not None and total != expected_size:
                    raise CosVerificationError(
                        f"下载校验失败：对象 {key} 的大小与响应不一致"
                    )
                if expected_crc is not None and str(crc.digest()) != expected_crc:
                    raise CosVerificationError(
                        f"下载校验失败：对象 {key} 的 CRC64 与响应不一致"
                    )
                if os.path.lexists(destination):
                    raise FileExistsError(destination)
                os.replace(temp_path, destination)
                temp_path = None
                return RemoteObject(
                    size=total,
                    etag=response_headers.get("etag"),
                    crc64=expected_crc,
                    sha256=response_headers.get("x-cos-meta-sha256"),
                )
            finally:
                if temp_path is not None:
                    try:
                        os.unlink(temp_path)
                    except OSError:
                        pass
                if connection is not None:
                    try:
                        connection.close()
                    except OSError:
                        pass

        return self._retry(attempt, cancel_event, f"下载对象 {key}")

    # ---------------------------------------------------------------- copying

    def _copy_source(self, key):
        return f"{self.bucket}.cos.{self.region}.myqcloud.com/{_quote(key, safe='/-_.~')}"

    @staticmethod
    def _verify_copy(remote, expected_size, expected_sha256, expected_crc64):
        if remote is None:
            raise CosVerificationError("复制校验失败：目标对象不存在")
        if remote.size != expected_size:
            raise CosVerificationError(
                f"复制校验失败：对象大小不一致（源 {expected_size}，目标 {remote.size}）"
            )
        if remote.sha256 != expected_sha256:
            raise CosVerificationError("复制校验失败：目标对象缺少正确的 SHA-256 元数据")
        if expected_crc64 is not None and remote.crc64 != expected_crc64:
            raise CosVerificationError("复制校验失败：目标对象 CRC64 与源对象不一致")

    def _copy_simple(self, src_key, dst_key, src_size, sha256, expected_crc64, cancel_event):
        source = self._copy_source(src_key)

        def attempt():
            if cancel_event is not None and cancel_event.is_set():
                raise OperationCanceled()
            response = self._request_once(
                "PUT",
                dst_key,
                headers={
                    "x-cos-copy-source": source,
                    "x-cos-metadata-directive": "Copy",
                },
                body=b"",
            )
            if not 200 <= response.status < 300:
                raise self._error_from_response(response, "PUT", dst_key)
            root = self._raise_if_error_body(response)
            if root is None or _local_name(root.tag) != "CopyObjectResult":
                raise CosProtocolError("COS 复制响应格式无效")
            remote = self._head_required(dst_key)
            self._verify_copy(remote, src_size, sha256, expected_crc64)
            return remote

        return self._retry(attempt, cancel_event, f"复制对象 {src_key} -> {dst_key}")

    def _copy_multipart(
        self, src_key, dst_key, src_size, sha256, expected_crc64, cancel_event
    ):
        part_size = self._effective_part_size(src_size, self.copy_part_size)
        source = self._copy_source(src_key)
        upload_id = self._initiate_multipart(
            dst_key, {"x-cos-meta-sha256": sha256}, cancel_event
        )
        completed = False
        parts = []
        try:
            total_parts = (src_size + part_size - 1) // part_size
            for part_number in range(1, total_parts + 1):
                if cancel_event is not None and cancel_event.is_set():
                    raise OperationCanceled()
                start = (part_number - 1) * part_size
                end = min(src_size - 1, start + part_size - 1)
                byte_range = f"bytes={start}-{end}"

                def copy_part(part_number=part_number, byte_range=byte_range):
                    if cancel_event is not None and cancel_event.is_set():
                        raise OperationCanceled()
                    response = self._request_once(
                        "PUT",
                        dst_key,
                        query={"partNumber": part_number, "uploadId": upload_id},
                        headers={
                            "x-cos-copy-source": source,
                            "x-cos-copy-source-range": byte_range,
                        },
                        body=b"",
                    )
                    if not 200 <= response.status < 300:
                        raise self._error_from_response(response, "PUT", dst_key)
                    root = self._raise_if_error_body(response)
                    etag = _xml_text(root, "ETag") or response.headers.get("etag")
                    if not etag:
                        raise CosProtocolError("COS 复制分片未返回 ETag")
                    return etag

                etag = self._retry(
                    copy_part,
                    cancel_event,
                    f"复制分片 {part_number}/{total_parts} {dst_key}",
                )
                parts.append((part_number, etag))

            def verify(remote):
                self._verify_copy(remote, src_size, sha256, expected_crc64)

            remote = self._complete_multipart(
                dst_key, upload_id, parts, cancel_event=cancel_event, verify=verify
            )
            completed = True
            return remote
        finally:
            if not completed:
                self._abort_multipart(dst_key, upload_id)

    def copy_object(
        self,
        src_key,
        dst_key,
        src_size,
        sha256,
        expected_crc64=None,
        cancel_event=None,
    ):
        """Copy an object within the bucket using COS server-side copy."""
        if src_size <= self.copy_threshold:
            return self._copy_simple(
                src_key, dst_key, src_size, sha256, expected_crc64, cancel_event
            )
        return self._copy_multipart(
            src_key, dst_key, src_size, sha256, expected_crc64, cancel_event
        )
