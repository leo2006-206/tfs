use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};

use pyo3::exceptions::{
    PyFileExistsError, PyKeyError, PyKeyboardInterrupt, PyOverflowError, PyRuntimeError,
    PySystemExit, PyTypeError, PyValueError,
};
use pyo3::prelude::*;
use pyo3::types::{PyBool, PyByteArray, PyBytes, PyDict, PyInt, PyList};
use serde::Serialize;

use tfs_core::container::pack_paths;
use tfs_core::ops::{
    archive_info, find_entries, grep_archive, head_lines, slice_lines, tail_lines,
    unpack_archive_configured, wc_entries, FindFilter, GrepOptions, UnpackOptions,
};
use tfs_core::{
    inspect_schema, parse_byte_size, query_entry, read_columns_ordered, validate_jobs, Archive,
    ByteCodec, CodecOptions, CodecRegistry, DetectedKind, IntegrityMode, PackOptions, QueryOptions,
    RoundtripMode, TfsError, TransformPolicy, MIN_MEM_BUDGET_BYTES,
};

static GLOBAL_REGISTRY: OnceLock<Arc<CodecRegistry>> = OnceLock::new();

/// Stashes the original Python exception raised inside a `PyByteCodec` callback across
/// `tfs_core` / Rayon boundaries so `KeyboardInterrupt`, `SystemExit`, `TypeError`, etc.
/// are re-raised with their original exception type (`M14`).
static LAST_CODEC_PYERR: Mutex<Option<(String, bool, PyErr)>> = Mutex::new(None);

fn registry() -> Arc<CodecRegistry> {
    Arc::clone(GLOBAL_REGISTRY.get_or_init(|| Arc::new(CodecRegistry::with_builtins())))
}

fn stash_codec_pyerr(py: Python<'_>, codec_id: &str, err: PyErr) {
    let high_priority = err.is_instance_of::<PyKeyboardInterrupt>(py)
        || err.is_instance_of::<PySystemExit>(py);
    if let Ok(mut slot) = LAST_CODEC_PYERR.lock() {
        let replace = match slot.as_ref() {
            None => true,
            Some((_, prev_high, _)) => !*prev_high || high_priority,
        };
        if replace {
            *slot = Some((codec_id.to_string(), high_priority, err));
        }
    }
}

fn take_codec_pyerr(codec_id: &str) -> Option<PyErr> {
    let mut slot = LAST_CODEC_PYERR.lock().ok()?;
    if slot.as_ref().is_some_and(|(id, _, _)| id == codec_id) {
        slot.take().map(|(_, _, err)| err)
    } else {
        None
    }
}

fn clear_codec_pyerr() {
    if let Ok(mut slot) = LAST_CODEC_PYERR.lock() {
        if let Some((_, _, err)) = slot.take() {
            if unsafe { pyo3::ffi::Py_IsInitialized() } != 0 {
                Python::with_gil(|_py| drop(err));
            } else {
                std::mem::forget(err);
            }
        }
    }
}

fn to_py_err(err: TfsError) -> PyErr {
    match err {
        TfsError::Io(io_err) => PyErr::from(io_err),
        TfsError::AlreadyExists(m) => PyFileExistsError::new_err(m),
        TfsError::NotFound(m) => PyKeyError::new_err(m),
        TfsError::Query(m) | TfsError::UnknownCodec(m) | TfsError::InvalidFormat(m) => {
            PyValueError::new_err(m)
        }
        TfsError::Codec { codec, message } => {
            if let Some(py_err) = take_codec_pyerr(&codec) {
                return py_err;
            }
            PyRuntimeError::new_err(format!("codec error ({codec}): {message}"))
        }
        other => PyRuntimeError::new_err(other.to_string()),
    }
}

fn resolve_member_idx(inner: &Archive, member: Option<&str>) -> PyResult<usize> {
    if member.is_none() && inner.entries().len() > 1 {
        return Err(PyValueError::new_err(format!(
            "archive contains {} entries; pass member='path/inside/archive'",
            inner.entries().len()
        )));
    }
    inner
        .resolve_single_entry(member)
        .map(|(idx, _)| idx)
        .map_err(to_py_err)
}

fn json_to_py(py: Python<'_>, val: &serde_json::Value) -> PyResult<Py<PyAny>> {
    match val {
        serde_json::Value::Null => Ok(py.None()),
        serde_json::Value::Bool(b) => Ok(b.into_pyobject(py)?.to_owned().into_any().unbind()),
        serde_json::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Ok(i.into_pyobject(py)?.into_any().unbind())
            } else if let Some(u) = n.as_u64() {
                Ok(u.into_pyobject(py)?.into_any().unbind())
            } else if let Some(f) = n.as_f64() {
                Ok(f.into_pyobject(py)?.into_any().unbind())
            } else {
                Ok(py.None())
            }
        }
        serde_json::Value::String(s) => Ok(s.into_pyobject(py)?.into_any().unbind()),
        serde_json::Value::Array(arr) => {
            let list = PyList::empty(py);
            for item in arr {
                list.append(json_to_py(py, item)?)?;
            }
            Ok(list.into_any().unbind())
        }
        serde_json::Value::Object(map) => {
            let dict = PyDict::new(py);
            for (k, v) in map {
                dict.set_item(k, json_to_py(py, v)?)?;
            }
            Ok(dict.into_any().unbind())
        }
    }
}

fn serialize_to_py<T: Serialize>(py: Python<'_>, val: &T) -> PyResult<Py<PyAny>> {
    let jv = serde_json::to_value(val).map_err(|e| PyRuntimeError::new_err(e.to_string()))?;
    json_to_py(py, &jv)
}

fn parse_mode(s: &str) -> PyResult<RoundtripMode> {
    match s.to_ascii_lowercase().as_str() {
        "strict" => Ok(RoundtripMode::Strict),
        "semantic" => Ok(RoundtripMode::Semantic),
        other => Err(PyValueError::new_err(format!(
            "invalid mode '{other}' (expected 'strict' or 'semantic')"
        ))),
    }
}

fn parse_integrity(s: &str) -> PyResult<IntegrityMode> {
    match s.to_ascii_lowercase().as_str() {
        "file" => Ok(IntegrityMode::File),
        "block" => Ok(IntegrityMode::Block),
        other => Err(PyValueError::new_err(format!(
            "invalid integrity '{other}' (expected 'file' or 'block')"
        ))),
    }
}

fn parse_transform(s: &str) -> PyResult<TransformPolicy> {
    match s.to_ascii_lowercase().as_str() {
        "auto" => Ok(TransformPolicy::Auto),
        "raw" => Ok(TransformPolicy::Raw),
        "tabular" => Ok(TransformPolicy::Tabular),
        "jsonl" => Ok(TransformPolicy::Jsonl),
        "json" | "json_tree" => Ok(TransformPolicy::JsonTree),
        "log_template" => Ok(TransformPolicy::LogTemplate),
        "front_code" => Ok(TransformPolicy::FrontCode),
        other => Err(PyValueError::new_err(format!(
            "invalid transform '{other}' (expected auto|raw|tabular|jsonl|json|log_template|front_code)"
        ))),
    }
}

fn parse_kind(s: &str) -> PyResult<DetectedKind> {
    match s.to_ascii_lowercase().as_str() {
        "tabular" => Ok(DetectedKind::Tabular),
        "jsonl" => Ok(DetectedKind::Jsonl),
        "json" => Ok(DetectedKind::Json),
        "log" => Ok(DetectedKind::Log),
        "toml" => Ok(DetectedKind::Toml),
        "yaml" => Ok(DetectedKind::Yaml),
        "markdown" => Ok(DetectedKind::Markdown),
        "text" => Ok(DetectedKind::Text),
        "binary" => Ok(DetectedKind::Binary),
        other => Err(PyValueError::new_err(format!("unknown kind '{other}'"))),
    }
}

fn extract_paths(obj: &Bound<'_, PyAny>) -> PyResult<Vec<PathBuf>> {
    if let Ok(single) = obj.extract::<PathBuf>() {
        return Ok(vec![single]);
    }
    if obj.is_instance_of::<PyBytes>() || obj.is_instance_of::<PyByteArray>() {
        return Err(PyTypeError::new_err(
            "inputs must be a path (str/Path) or an iterable of paths",
        ));
    }
    let iter = obj.try_iter().map_err(|_| {
        PyTypeError::new_err("inputs must be a path (str/Path) or an iterable of paths")
    })?;
    let mut out = Vec::new();
    for item in iter {
        let item = item?;
        let p = item.extract::<PathBuf>().map_err(|_| {
            PyTypeError::new_err("each item in inputs must be a str or os.PathLike")
        })?;
        out.push(p);
    }
    Ok(out)
}

fn extract_globs(obj: Option<&Bound<'_, PyAny>>) -> PyResult<Vec<String>> {
    let Some(obj) = obj else {
        return Ok(Vec::new());
    };
    if let Ok(s) = obj.extract::<String>() {
        return Ok(vec![s]);
    }
    if obj.is_instance_of::<PyBytes>() || obj.is_instance_of::<PyByteArray>() {
        return Err(PyTypeError::new_err("glob must be a str or iterable of str"));
    }
    let iter = obj
        .try_iter()
        .map_err(|_| PyTypeError::new_err("glob must be a str or iterable of str"))?;
    let mut out = Vec::new();
    for item in iter {
        let item = item?;
        out.push(
            item.extract::<String>()
                .map_err(|_| PyTypeError::new_err("glob patterns must be strings"))?,
        );
    }
    Ok(out)
}

fn extract_strict_bytes(
    py: Python<'_>,
    obj: &Py<PyAny>,
    codec_id: &str,
    fn_name: &str,
) -> tfs_core::Result<Vec<u8>> {
    let bound = obj.bind(py);
    if let Ok(b) = bound.downcast::<PyBytes>() {
        return Ok(b.as_bytes().to_vec());
    }
    if let Ok(ba) = bound.downcast::<PyByteArray>() {
        // Safety: GIL is held and we copy bytes immediately without re-entering Python.
        return Ok(unsafe { ba.as_bytes() }.to_vec());
    }
    let ty_name = bound
        .get_type()
        .name()
        .map(|s| s.to_string())
        .unwrap_or_else(|_| "unknown".to_string());
    let msg = format!("{fn_name} must return bytes or bytearray, got {ty_name}");
    stash_codec_pyerr(py, codec_id, PyTypeError::new_err(msg.clone()));
    Err(TfsError::Codec {
        codec: codec_id.to_string(),
        message: msg,
    })
}

/// Adapter wrapping Python `compress(data, level)` / `decompress(data, raw_len)` callables
/// as a `tfs_core::ByteCodec`.
struct PyByteCodec {
    id: String,
    compress_fn: Option<Py<PyAny>>,
    decompress_fn: Option<Py<PyAny>>,
}

impl Drop for PyByteCodec {
    fn drop(&mut self) {
        if self.compress_fn.is_some() || self.decompress_fn.is_some() {
            if unsafe { pyo3::ffi::Py_IsInitialized() } != 0 {
                Python::with_gil(|_py| {
                    drop(self.compress_fn.take());
                    drop(self.decompress_fn.take());
                });
            } else {
                std::mem::forget(self.compress_fn.take());
                std::mem::forget(self.decompress_fn.take());
            }
        }
    }
}

impl ByteCodec for PyByteCodec {
    fn id(&self) -> &str {
        &self.id
    }

    fn compress(&self, input: &[u8], opts: &CodecOptions) -> tfs_core::Result<Vec<u8>> {
        Python::with_gil(|py| {
            let py_bytes = PyBytes::new(py, input);
            let func = self.compress_fn.as_ref().ok_or_else(|| TfsError::Codec {
                codec: self.id.clone(),
                message: "codec compress function unavailable".into(),
            })?;
            let res = func.call1(py, (py_bytes, opts.level)).map_err(|e| {
                let msg = e.to_string();
                stash_codec_pyerr(py, &self.id, e);
                TfsError::Codec {
                    codec: self.id.clone(),
                    message: msg,
                }
            })?;
            extract_strict_bytes(py, &res, &self.id, "compress")
        })
    }

    fn decompress(&self, input: &[u8], raw_len: usize) -> tfs_core::Result<Vec<u8>> {
        Python::with_gil(|py| {
            let py_bytes = PyBytes::new(py, input);
            let func = self.decompress_fn.as_ref().ok_or_else(|| TfsError::Codec {
                codec: self.id.clone(),
                message: "codec decompress function unavailable".into(),
            })?;
            let res = func.call1(py, (py_bytes, raw_len)).map_err(|e| {
                let msg = e.to_string();
                stash_codec_pyerr(py, &self.id, e);
                TfsError::Codec {
                    codec: self.id.clone(),
                    message: msg,
                }
            })?;
            extract_strict_bytes(py, &res, &self.id, "decompress")
        })
    }
}

/// List all registered compression codec adapter IDs.
#[pyfunction]
fn list_codecs() -> Vec<String> {
    registry().list_ids()
}

/// Register a custom Python compression codec adapter.
///
/// Accepts positional `(codec_id, compress, decompress)`, keyword `compress=` / `decompress=`,
/// or legacy keyword `compress_fn=` / `decompress_fn=`.
///
/// `compress(data: bytes, level: int | None) -> bytes`
/// `decompress(data: bytes, raw_len: int) -> bytes`
#[pyfunction]
#[pyo3(signature = (
    codec_id,
    compress = None,
    decompress = None,
    *,
    compress_fn = None,
    decompress_fn = None,
))]
fn register_codec(
    py: Python<'_>,
    codec_id: String,
    compress: Option<Py<PyAny>>,
    decompress: Option<Py<PyAny>>,
    compress_fn: Option<Py<PyAny>>,
    decompress_fn: Option<Py<PyAny>>,
) -> PyResult<()> {
    if codec_id.trim().is_empty() {
        return Err(PyValueError::new_err("codec_id cannot be empty"));
    }
    if CodecRegistry::is_builtin(&codec_id) {
        return Err(PyValueError::new_err(format!(
            "cannot overwrite built-in codec '{codec_id}'"
        )));
    }
    let comp = match (compress, compress_fn) {
        (Some(_), Some(_)) => {
            return Err(PyTypeError::new_err(
                "specify either 'compress' or 'compress_fn', not both",
            ))
        }
        (Some(f), None) | (None, Some(f)) => f,
        (None, None) => {
            return Err(PyTypeError::new_err("missing required argument 'compress'"))
        }
    };
    let decomp = match (decompress, decompress_fn) {
        (Some(_), Some(_)) => {
            return Err(PyTypeError::new_err(
                "specify either 'decompress' or 'decompress_fn', not both",
            ))
        }
        (Some(f), None) | (None, Some(f)) => f,
        (None, None) => {
            return Err(PyTypeError::new_err("missing required argument 'decompress'"))
        }
    };
    if !comp.bind(py).is_callable() {
        return Err(PyTypeError::new_err("'compress' must be callable"));
    }
    if !decomp.bind(py).is_callable() {
        return Err(PyTypeError::new_err("'decompress' must be callable"));
    }
    registry()
        .register_custom(Arc::new(PyByteCodec {
            id: codec_id,
            compress_fn: Some(comp),
            decompress_fn: Some(decomp),
        }))
        .map_err(to_py_err)?;
    Ok(())
}

/// Unregister a custom Python compression codec adapter (refuses built-in codecs).
#[pyfunction]
fn unregister_codec(codec_id: &str) -> PyResult<bool> {
    registry().unregister(codec_id).map_err(to_py_err)
}

fn extract_nonbool_int<T>(obj: &Bound<'_, PyAny>, name: &str) -> PyResult<T>
where
    for<'a> T: pyo3::FromPyObject<'a>,
{
    if obj.is_instance_of::<PyBool>() || !obj.is_instance_of::<PyInt>() {
        return Err(PyTypeError::new_err(format!("{name} must be an int")));
    }
    obj.extract::<T>()
}

fn extract_opt_nonbool_int<T>(obj: Option<&Bound<'_, PyAny>>, name: &str) -> PyResult<Option<T>>
where
    for<'a> T: pyo3::FromPyObject<'a>,
{
    match obj {
        Some(o) => Ok(Some(extract_nonbool_int(o, name)?)),
        None => Ok(None),
    }
}

fn extract_jobs(obj: Option<&Bound<'_, PyAny>>) -> PyResult<Option<usize>> {
    let Some(obj) = obj else {
        return Ok(None);
    };
    if obj.is_instance_of::<PyBool>() || !obj.is_instance_of::<PyInt>() {
        return Err(PyTypeError::new_err(
            "jobs must be an int >= 1 (or None to auto-detect CPU cores)",
        ));
    }
    if obj.lt(0)? {
        return Err(PyValueError::new_err(
            "jobs must be >= 1 (or None to auto-detect CPU cores)",
        ));
    }
    let n = obj
        .extract::<usize>()
        .map_err(|_| PyOverflowError::new_err("jobs exceeds supported integer range"))?;
    validate_jobs(Some(n)).map_err(to_py_err)?;
    Ok(Some(n))
}

fn extract_mem_budget(obj: Option<&Bound<'_, PyAny>>) -> PyResult<Option<u64>> {
    let Some(obj) = obj else {
        return Ok(None);
    };
    if obj.is_instance_of::<PyBool>() {
        return Err(PyTypeError::new_err(
            "mem_budget must be an int (bytes) or size string like '256M' / '1G'",
        ));
    }
    let bytes = if obj.is_instance_of::<PyInt>() {
        if obj.lt(0)? {
            return Err(PyValueError::new_err(format!(
                "mem_budget must be >= 1 MiB ({MIN_MEM_BUDGET_BYTES} bytes)"
            )));
        }
        obj.extract::<u64>()
            .map_err(|_| PyOverflowError::new_err("mem_budget overflows 64-bit unsigned integer"))?
    } else if let Ok(s) = obj.extract::<String>() {
        parse_byte_size(&s).map_err(to_py_err)?
    } else {
        return Err(PyTypeError::new_err(
            "mem_budget must be an int (bytes) or size string like '256M' / '1G'",
        ));
    };
    if bytes < MIN_MEM_BUDGET_BYTES {
        return Err(PyValueError::new_err(format!(
            "mem_budget ({bytes} B) is too small; minimum is 1 MiB ({MIN_MEM_BUDGET_BYTES} B)"
        )));
    }
    Ok(Some(bytes))
}

/// Pack one or more files or directories into a `.tfs` archive.
#[pyfunction]
#[pyo3(signature = (
    inputs,
    output,
    *,
    codec = "zstd",
    level = None,
    mode = "strict",
    integrity = "file",
    transform = "auto",
    prefer_queryable = false,
    block_size_kib = None,
    chunk_size_kib = None,
    enable_dict = true,
    verify = false,
    jobs = None,
    mem_budget = None,
))]
#[allow(clippy::too_many_arguments)]
fn pack(
    py: Python<'_>,
    inputs: &Bound<'_, PyAny>,
    output: PathBuf,
    codec: &str,
    level: Option<&Bound<'_, PyAny>>,
    mode: &str,
    integrity: &str,
    transform: &str,
    prefer_queryable: bool,
    block_size_kib: Option<&Bound<'_, PyAny>>,
    chunk_size_kib: Option<&Bound<'_, PyAny>>,
    enable_dict: bool,
    verify: bool,
    jobs: Option<&Bound<'_, PyAny>>,
    mem_budget: Option<&Bound<'_, PyAny>>,
) -> PyResult<Py<PyAny>> {
    let input_paths = extract_paths(inputs)?;
    if input_paths.is_empty() {
        return Err(PyValueError::new_err("inputs cannot be empty"));
    }
    let level: Option<i32> = extract_opt_nonbool_int(level, "level")?;
    let block_size_kib: usize =
        extract_opt_nonbool_int(block_size_kib, "block_size_kib")?.unwrap_or(2048);
    let chunk_size_kib: usize =
        extract_opt_nonbool_int(chunk_size_kib, "chunk_size_kib")?.unwrap_or(4096);
    if block_size_kib == 0 {
        return Err(PyValueError::new_err("block_size_kib must be >= 1"));
    }
    if chunk_size_kib == 0 {
        return Err(PyValueError::new_err("chunk_size_kib must be >= 1"));
    }
    let jobs = extract_jobs(jobs)?;
    let mem_budget_bytes = extract_mem_budget(mem_budget)?;
    let solid_block_size = block_size_kib
        .checked_mul(1024)
        .ok_or_else(|| PyValueError::new_err("block_size_kib overflows usize"))?;
    let large_chunk_size = chunk_size_kib
        .checked_mul(1024)
        .ok_or_else(|| PyValueError::new_err("chunk_size_kib overflows usize"))?;

    let opts = PackOptions {
        codec_id: codec.to_string(),
        codec_opts: CodecOptions {
            level,
            ..Default::default()
        },
        mode: parse_mode(mode)?,
        integrity_mode: parse_integrity(integrity)?,
        transform_policy: parse_transform(transform)?,
        prefer_queryable,
        solid_block_size,
        large_chunk_size,
        enable_dict,
        verify_after_write: verify,
        jobs,
        mem_budget_bytes,
        ..Default::default()
    };
    let reg = registry();
    clear_codec_pyerr();
    let summary = py
        .allow_threads(|| pack_paths(&input_paths, &output, reg, &opts))
        .map_err(to_py_err)?;
    clear_codec_pyerr();
    serialize_to_py(py, &summary)
}

/// Unpack all or glob-filtered entries from a `.tfs` archive to `output`.
#[pyfunction]
#[pyo3(signature = (
    archive,
    output = PathBuf::from("."),
    *,
    globs = None,
    verify = true,
    force = false,
    jobs = None,
    mem_budget = None,
))]
#[allow(clippy::too_many_arguments)]
fn unpack(
    py: Python<'_>,
    archive: PathBuf,
    output: PathBuf,
    globs: Option<&Bound<'_, PyAny>>,
    verify: bool,
    force: bool,
    jobs: Option<&Bound<'_, PyAny>>,
    mem_budget: Option<&Bound<'_, PyAny>>,
) -> PyResult<Py<PyAny>> {
    let globs = extract_globs(globs)?;
    let jobs = extract_jobs(jobs)?;
    let mem_budget_bytes = extract_mem_budget(mem_budget)?;
    let reg = registry();
    let unpack_opts = UnpackOptions {
        globs,
        verify_sha256: verify,
        force,
        jobs,
        mem_budget_bytes,
    };
    clear_codec_pyerr();
    let summary = py
        .allow_threads(|| {
            let arc = Archive::open(&archive, reg)?;
            unpack_archive_configured(&arc, &output, &unpack_opts)
        })
        .map_err(to_py_err)?;
    clear_codec_pyerr();
    serialize_to_py(py, &summary)
}

/// Verify CRC32 checksums and strict SHA-256 digests of a `.tfs` archive.
#[pyfunction]
#[pyo3(signature = (archive, *, jobs = None, mem_budget = None))]
fn verify(
    py: Python<'_>,
    archive: PathBuf,
    jobs: Option<&Bound<'_, PyAny>>,
    mem_budget: Option<&Bound<'_, PyAny>>,
) -> PyResult<Py<PyAny>> {
    let jobs = extract_jobs(jobs)?;
    let mem_budget_bytes = extract_mem_budget(mem_budget)?;
    let reg = registry();
    clear_codec_pyerr();
    let report = py
        .allow_threads(|| {
            let arc = Archive::open(&archive, reg)?;
            let rep = arc.verify_detailed_with_budget(jobs, mem_budget_bytes)?;
            if rep.ok {
                Ok(rep)
            } else {
                Err(TfsError::Integrity(
                    tfs_core::container::format_verify_issues(&rep.issues),
                ))
            }
        })
        .map_err(to_py_err)?;
    clear_codec_pyerr();
    serialize_to_py(py, &report)
}

/// Read-only handle to an opened `.tfs` archive (supports `with tfs.open(path) as arc:`).
#[pyclass(name = "Archive")]
struct PyArchive {
    inner: Option<Arc<Archive>>,
}

impl PyArchive {
    fn get_inner(&self) -> PyResult<Arc<Archive>> {
        self.inner
            .as_ref()
            .map(Arc::clone)
            .ok_or_else(|| PyValueError::new_err("I/O operation on closed Archive"))
    }
}

#[pymethods]
impl PyArchive {
    fn __enter__(slf: Py<Self>, py: Python<'_>) -> PyResult<Py<Self>> {
        slf.borrow(py).get_inner()?;
        Ok(slf)
    }

    #[pyo3(signature = (_exc_type = None, _exc_val = None, _exc_tb = None))]
    fn __exit__(
        &mut self,
        _exc_type: Option<&Bound<'_, PyAny>>,
        _exc_val: Option<&Bound<'_, PyAny>>,
        _exc_tb: Option<&Bound<'_, PyAny>>,
    ) -> bool {
        self.close();
        false
    }

    /// Close this archive handle; subsequent operations raise `ValueError`.
    fn close(&mut self) {
        self.inner = None;
    }

    /// True if `close()` has been called or the context manager has exited.
    #[getter]
    fn closed(&self) -> bool {
        self.inner.is_none()
    }

    fn __len__(&self) -> PyResult<usize> {
        Ok(self.get_inner()?.entries().len())
    }

    fn __repr__(&self) -> String {
        match &self.inner {
            Some(inner) => format!(
                "Archive(path={:?}, entries={})",
                inner.path().display().to_string(),
                inner.entries().len()
            ),
            None => "Archive(closed)".to_string(),
        }
    }

    /// Return archive summary metadata as a dict.
    fn info(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        let inner = self.get_inner()?;
        let info = archive_info(&inner);
        serialize_to_py(py, &info)
    }

    /// Verify block CRC32 checksums and SHA-256 digests.
    #[pyo3(signature = (*, jobs = None, mem_budget = None))]
    fn verify(
        &self,
        py: Python<'_>,
        jobs: Option<&Bound<'_, PyAny>>,
        mem_budget: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<Py<PyAny>> {
        let jobs = extract_jobs(jobs)?;
        let mem_budget_bytes = extract_mem_budget(mem_budget)?;
        let inner = self.get_inner()?;
        clear_codec_pyerr();
        let rep = py
            .allow_threads(|| {
                let rep = inner.verify_detailed_with_budget(jobs, mem_budget_bytes)?;
                if rep.ok {
                    Ok(rep)
                } else {
                    Err(TfsError::Integrity(
                        tfs_core::container::format_verify_issues(&rep.issues),
                    ))
                }
            })
            .map_err(to_py_err)?;
        clear_codec_pyerr();
        serialize_to_py(py, &rep)
    }

    /// List entries (optionally filtered by glob str or list[str], kind, size, or line count).
    #[pyo3(signature = (
        glob = None,
        *,
        kind = None,
        min_size = None,
        max_size = None,
        min_lines = None,
        max_lines = None,
    ))]
    #[allow(clippy::too_many_arguments)]
    fn list(
        &self,
        py: Python<'_>,
        glob: Option<&Bound<'_, PyAny>>,
        kind: Option<&str>,
        min_size: Option<&Bound<'_, PyAny>>,
        max_size: Option<&Bound<'_, PyAny>>,
        min_lines: Option<&Bound<'_, PyAny>>,
        max_lines: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<Py<PyAny>> {
        let inner = self.get_inner()?;
        let globs = extract_globs(glob)?;
        let parsed_kind = match kind {
            Some(k) => Some(parse_kind(k)?),
            None => None,
        };
        let min_size = extract_opt_nonbool_int(min_size, "min_size")?;
        let max_size = extract_opt_nonbool_int(max_size, "max_size")?;
        let min_lines = extract_opt_nonbool_int(min_lines, "min_lines")?;
        let max_lines = extract_opt_nonbool_int(max_lines, "max_lines")?;
        let filter = FindFilter {
            globs,
            kind: parsed_kind,
            min_size,
            max_size,
            min_lines,
            max_lines,
        };
        let entries = find_entries(&inner, &filter).map_err(to_py_err)?;
        serialize_to_py(py, &entries)
    }

    /// Return metadata dict for a single entry (auto-selects sole entry if member is None).
    #[pyo3(signature = (member = None))]
    fn stat(&self, py: Python<'_>, member: Option<&str>) -> PyResult<Py<PyAny>> {
        let inner = self.get_inner()?;
        let idx = resolve_member_idx(&inner, member)?;
        let summary = tfs_core::ops::EntrySummary::from_archive(&inner, idx);
        serialize_to_py(py, &summary)
    }

    /// Read full raw bytes of an archive entry.
    #[pyo3(signature = (member = None))]
    fn read_bytes<'py>(&self, py: Python<'py>, member: Option<&str>) -> PyResult<Bound<'py, PyBytes>> {
        let inner = self.get_inner()?;
        let idx = resolve_member_idx(&inner, member)?;
        clear_codec_pyerr();
        let data = py
            .allow_threads(|| inner.read_entry_bytes(idx))
            .map_err(to_py_err)?;
        clear_codec_pyerr();
        Ok(PyBytes::new(py, &data))
    }

    /// Read full text of an archive entry decoded with `encoding` and `errors`.
    #[pyo3(signature = (member = None, *, encoding = "utf-8", errors = "strict"))]
    fn read_text(
        &self,
        py: Python<'_>,
        member: Option<&str>,
        encoding: &str,
        errors: &str,
    ) -> PyResult<String> {
        let inner = self.get_inner()?;
        let idx = resolve_member_idx(&inner, member)?;
        clear_codec_pyerr();
        let data = py
            .allow_threads(|| inner.read_entry_bytes(idx))
            .map_err(to_py_err)?;
        clear_codec_pyerr();
        let py_bytes = PyBytes::new(py, &data);
        py_bytes
            .call_method1("decode", (encoding, errors))?
            .extract::<String>()
    }

    /// Read first `n` lines as `list[(line_number, text)]`.
    /// Accepts `head(n)` on single-file archives or `head(member, n)`.
    #[pyo3(signature = (member_or_n = None, n = None, *, member = None))]
    fn head(
        &self,
        py: Python<'_>,
        member_or_n: Option<&Bound<'_, PyAny>>,
        n: Option<&Bound<'_, PyAny>>,
        member: Option<String>,
    ) -> PyResult<Vec<(u64, String)>> {
        let inner = self.get_inner()?;
        let n = extract_opt_nonbool_int(n, "n")?;
        let (resolved_member, resolved_n) = parse_member_or_count(member_or_n, n, member, 20)?;
        let idx = resolve_member_idx(&inner, resolved_member.as_deref())?;
        clear_codec_pyerr();
        let out = py
            .allow_threads(|| head_lines(&inner, idx, resolved_n))
            .map_err(to_py_err)?;
        clear_codec_pyerr();
        Ok(out)
    }

    /// Read last `n` lines as `list[(line_number, text)]`.
    /// Accepts `tail(n)` on single-file archives or `tail(member, n)`.
    #[pyo3(signature = (member_or_n = None, n = None, *, member = None))]
    fn tail(
        &self,
        py: Python<'_>,
        member_or_n: Option<&Bound<'_, PyAny>>,
        n: Option<&Bound<'_, PyAny>>,
        member: Option<String>,
    ) -> PyResult<Vec<(u64, String)>> {
        let inner = self.get_inner()?;
        let n = extract_opt_nonbool_int(n, "n")?;
        let (resolved_member, resolved_n) = parse_member_or_count(member_or_n, n, member, 20)?;
        let idx = resolve_member_idx(&inner, resolved_member.as_deref())?;
        clear_codec_pyerr();
        let out = py
            .allow_threads(|| tail_lines(&inner, idx, resolved_n))
            .map_err(to_py_err)?;
        clear_codec_pyerr();
        Ok(out)
    }

    /// Read 1-based inclusive line range `[start..=end]` as `list[(line_number, text)]`.
    /// Accepts `slice(start, end)` on single-file archives or `slice(member, start, end)`.
    #[pyo3(signature = (member_or_start = None, start = None, end = None, *, member = None))]
    fn slice(
        &self,
        py: Python<'_>,
        member_or_start: Option<&Bound<'_, PyAny>>,
        start: Option<&Bound<'_, PyAny>>,
        end: Option<&Bound<'_, PyAny>>,
        member: Option<String>,
    ) -> PyResult<Vec<(u64, String)>> {
        let inner = self.get_inner()?;
        let start = extract_opt_nonbool_int(start, "start")?;
        let end = extract_opt_nonbool_int(end, "end")?;
        let (resolved_member, resolved_start, resolved_end) = match member_or_start {
            Some(obj) if !obj.is_instance_of::<PyBool>() && obj.extract::<u64>().is_ok() => {
                let s = obj.extract::<u64>()?;
                match (start, end) {
                    (Some(e), None) => (member, s, Some(e)),
                    (None, e) => (member, s, e),
                    (Some(_), Some(_)) => {
                        return Err(PyTypeError::new_err(
                            "slice() takes at most 2 line arguments (start, end) when member is omitted",
                        ))
                    }
                }
            }
            Some(obj) => {
                let m = obj.extract::<String>().map_err(|_| {
                    PyTypeError::new_err(
                        "first argument to slice() must be a member name (str) or start line (int)",
                    )
                })?;
                if member.is_some() {
                    return Err(PyTypeError::new_err(
                        "multiple values for argument 'member'",
                    ));
                }
                (Some(m), start.unwrap_or(1), end)
            }
            None => (member, start.unwrap_or(1), end),
        };
        let idx = resolve_member_idx(&inner, resolved_member.as_deref())?;
        clear_codec_pyerr();
        let out = py
            .allow_threads(|| slice_lines(&inner, idx, resolved_start, resolved_end))
            .map_err(to_py_err)?;
        clear_codec_pyerr();
        Ok(out)
    }

    /// Compute line/word/byte stats (set `fast=True` for O(1) metadata-only lines & bytes).
    #[pyo3(signature = (member = None, *, globs = None, fast = false))]
    fn wc(
        &self,
        py: Python<'_>,
        member: Option<&str>,
        globs: Option<&Bound<'_, PyAny>>,
        fast: bool,
    ) -> PyResult<Py<PyAny>> {
        let inner = self.get_inner()?;
        let parsed_globs = extract_globs(globs)?;
        if member.is_some() && !parsed_globs.is_empty() {
            return Err(PyValueError::new_err(
                "cannot specify both 'member' and 'globs'",
            ));
        }
        let indices: Vec<usize> = if let Some(m) = member {
            vec![resolve_member_idx(&inner, Some(m))?]
        } else if !parsed_globs.is_empty() {
            find_entries(
                &inner,
                &FindFilter {
                    globs: parsed_globs,
                    ..Default::default()
                },
            )
            .map_err(to_py_err)?
            .into_iter()
            .map(|e| e.index)
            .collect()
        } else {
            (0..inner.entries().len()).collect()
        };
        clear_codec_pyerr();
        let stats = py
            .allow_threads(|| wc_entries(&inner, &indices, !fast))
            .map_err(to_py_err)?;
        clear_codec_pyerr();
        serialize_to_py(py, &stats)
    }

    /// Search archive entries with regex or fixed literal strings.
    /// Accepts both `fixed_string=` and `fixed_strings=`.
    #[pyo3(signature = (
        pattern,
        *,
        member = None,
        globs = None,
        fixed_strings = None,
        fixed_string = None,
        ignore_case = false,
        invert_match = false,
        context = None,
        before_context = None,
        after_context = None,
        files_with_matches = false,
        max_matches = None,
    ))]
    #[allow(clippy::too_many_arguments)]
    fn grep(
        &self,
        py: Python<'_>,
        pattern: String,
        member: Option<String>,
        globs: Option<&Bound<'_, PyAny>>,
        fixed_strings: Option<bool>,
        fixed_string: Option<bool>,
        ignore_case: bool,
        invert_match: bool,
        context: Option<&Bound<'_, PyAny>>,
        before_context: Option<&Bound<'_, PyAny>>,
        after_context: Option<&Bound<'_, PyAny>>,
        files_with_matches: bool,
        max_matches: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<Py<PyAny>> {
        let inner = self.get_inner()?;
        let parsed_globs = extract_globs(globs)?;
        if member.is_some() && !parsed_globs.is_empty() {
            return Err(PyValueError::new_err(
                "cannot specify both 'member' and 'globs'",
            ));
        }
        let context: usize = extract_opt_nonbool_int(context, "context")?.unwrap_or(0);
        let before_context: Option<usize> =
            extract_opt_nonbool_int(before_context, "before_context")?;
        let after_context: Option<usize> =
            extract_opt_nonbool_int(after_context, "after_context")?;
        let max_matches: Option<usize> = extract_opt_nonbool_int(max_matches, "max_matches")?;
        let fixed = match (fixed_strings, fixed_string) {
            (Some(a), Some(b)) if a != b => {
                return Err(PyValueError::new_err(
                    "conflicting values for 'fixed_string' and 'fixed_strings'",
                ))
            }
            (Some(a), _) => a,
            (None, Some(b)) => b,
            (None, None) => false,
        };
        let opts = GrepOptions {
            pattern,
            fixed_string: fixed,
            ignore_case,
            context,
            before_context,
            after_context,
            invert_match,
            files_with_matches,
            max_matches,
            globs: parsed_globs,
            member,
        };
        clear_codec_pyerr();
        let rep = py
            .allow_threads(|| grep_archive(&inner, &opts))
            .map_err(to_py_err)?;
        clear_codec_pyerr();
        serialize_to_py(py, &rep)
    }

    /// Inspect CSV/TSV columns or JSONL keys & shapes (O(1) metadata-only when transformed).
    #[pyo3(signature = (member = None))]
    fn schema(&self, py: Python<'_>, member: Option<&str>) -> PyResult<Py<PyAny>> {
        let inner = self.get_inner()?;
        let idx = resolve_member_idx(&inner, member)?;
        clear_codec_pyerr();
        let sc = py
            .allow_threads(|| inspect_schema(&inner, idx))
            .map_err(to_py_err)?;
        clear_codec_pyerr();
        serialize_to_py(py, &sc)
    }

    /// Run a column/field-pruned query and return matching rows as `list[dict]`.
    #[pyo3(signature = (member = None, *, select = None, r#where = None, limit = None))]
    fn query(
        &self,
        py: Python<'_>,
        member: Option<&str>,
        select: Option<Vec<String>>,
        r#where: Option<String>,
        limit: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<Py<PyAny>> {
        let inner = self.get_inner()?;
        let limit: Option<usize> = extract_opt_nonbool_int(limit, "limit")?;
        let idx = resolve_member_idx(&inner, member)?;
        let empty_select = select.as_ref().is_some_and(Vec::is_empty);
        let opts = QueryOptions {
            select: if empty_select {
                vec!["\0".to_string()]
            } else {
                select.unwrap_or_default()
            },
            where_expr: r#where,
            limit,
        };
        clear_codec_pyerr();
        let res = py
            .allow_threads(|| query_entry(&inner, idx, &opts))
            .map_err(to_py_err)?;
        clear_codec_pyerr();

        let out = PyList::empty(py);
        if empty_select {
            for _ in &res.rows {
                out.append(PyDict::new(py))?;
            }
        } else {
            for row in &res.rows {
                let d = PyDict::new(py);
                for (col, val) in res.columns.iter().zip(row.iter()) {
                    d.set_item(col, json_to_py(py, val)?)?;
                }
                out.append(d)?;
            }
        }
        Ok(out.into_any().unbind())
    }

    /// Run a column/field-pruned query and return `{"columns", "rows", "stats"}`.
    #[pyo3(signature = (member = None, *, select = None, r#where = None, limit = None))]
    fn query_with_stats(
        &self,
        py: Python<'_>,
        member: Option<&str>,
        select: Option<Vec<String>>,
        r#where: Option<String>,
        limit: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<Py<PyAny>> {
        let inner = self.get_inner()?;
        let limit: Option<usize> = extract_opt_nonbool_int(limit, "limit")?;
        let idx = resolve_member_idx(&inner, member)?;
        let empty_select = select.as_ref().is_some_and(Vec::is_empty);
        let opts = QueryOptions {
            select: if empty_select {
                vec!["\0".to_string()]
            } else {
                select.unwrap_or_default()
            },
            where_expr: r#where,
            limit,
        };
        clear_codec_pyerr();
        let mut res = py
            .allow_threads(|| query_entry(&inner, idx, &opts))
            .map_err(to_py_err)?;
        clear_codec_pyerr();
        if empty_select {
            res.columns.clear();
            for row in &mut res.rows {
                row.clear();
            }
        }
        serialize_to_py(py, &res)
    }

    /// Read selected columns as a columnar `dict[str, list]` preserving requested column order.
    #[pyo3(signature = (member = None, *, columns = None, r#where = None, limit = None))]
    fn read_columns(
        &self,
        py: Python<'_>,
        member: Option<&str>,
        columns: Option<Vec<String>>,
        r#where: Option<String>,
        limit: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<Py<PyAny>> {
        let inner = self.get_inner()?;
        let limit: Option<usize> = extract_opt_nonbool_int(limit, "limit")?;
        let idx = resolve_member_idx(&inner, member)?;
        let empty_select = columns.as_ref().is_some_and(Vec::is_empty);
        let opts = QueryOptions {
            select: if empty_select {
                vec!["\0".to_string()]
            } else {
                columns.unwrap_or_default()
            },
            where_expr: r#where,
            limit,
        };
        clear_codec_pyerr();
        let (ordered_cols, _stats) = py
            .allow_threads(|| read_columns_ordered(&inner, idx, &opts))
            .map_err(to_py_err)?;
        clear_codec_pyerr();

        let dict = PyDict::new(py);
        if !empty_select {
            for (k, vals) in &ordered_cols {
                let list = PyList::empty(py);
                for v in vals {
                    list.append(json_to_py(py, v)?)?;
                }
                dict.set_item(k, list)?;
            }
        }
        Ok(dict.into_any().unbind())
    }
}

fn parse_member_or_count(
    member_or_n: Option<&Bound<'_, PyAny>>,
    n: Option<u64>,
    member: Option<String>,
    default_n: u64,
) -> PyResult<(Option<String>, u64)> {
    match member_or_n {
        Some(obj) if !obj.is_instance_of::<PyBool>() && obj.extract::<u64>().is_ok() => {
            if n.is_some() {
                return Err(PyTypeError::new_err("multiple values for argument 'n'"));
            }
            Ok((member, obj.extract::<u64>()?))
        }
        Some(obj) => {
            let m = obj.extract::<String>().map_err(|_| {
                PyTypeError::new_err("first argument must be a member name (str) or line count (int)")
            })?;
            if member.is_some() {
                return Err(PyTypeError::new_err("multiple values for argument 'member'"));
            }
            Ok((Some(m), n.unwrap_or(default_n)))
        }
        None => Ok((member, n.unwrap_or(default_n))),
    }
}

/// Open a `.tfs` archive for direct reading, searching, and querying.
#[pyfunction]
fn open(py: Python<'_>, path: PathBuf) -> PyResult<PyArchive> {
    let reg = registry();
    clear_codec_pyerr();
    let inner = py
        .allow_threads(|| Archive::open(&path, reg))
        .map_err(to_py_err)?;
    clear_codec_pyerr();
    Ok(PyArchive {
        inner: Some(Arc::new(inner)),
    })
}

#[pymodule]
fn tfs(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add("__version__", env!("CARGO_PKG_VERSION"))?;
    m.add_class::<PyArchive>()?;
    m.add_function(wrap_pyfunction!(list_codecs, m)?)?;
    m.add_function(wrap_pyfunction!(register_codec, m)?)?;
    m.add_function(wrap_pyfunction!(unregister_codec, m)?)?;
    m.add_function(wrap_pyfunction!(pack, m)?)?;
    m.add_function(wrap_pyfunction!(unpack, m)?)?;
    m.add_function(wrap_pyfunction!(verify, m)?)?;
    m.add_function(wrap_pyfunction!(open, m)?)?;
    Ok(())
}
