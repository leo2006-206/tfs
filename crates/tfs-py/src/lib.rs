use std::path::PathBuf;
use std::sync::{Arc, OnceLock};

use pyo3::exceptions::{PyKeyError, PyRuntimeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict, PyList};
use serde::Serialize;

use tfs_core::container::pack_paths;
use tfs_core::ops::{
    archive_info, find_entries, grep_archive, head_lines, slice_lines, tail_lines, unpack_archive,
    wc_entries, FindFilter, GrepOptions,
};
use tfs_core::{
    inspect_schema, query_entry, read_columns, Archive, ByteCodec, CodecOptions, CodecRegistry,
    DetectedKind, PackOptions, QueryOptions, RoundtripMode, TfsError, TransformPolicy,
};

static GLOBAL_REGISTRY: OnceLock<Arc<CodecRegistry>> = OnceLock::new();

fn registry() -> Arc<CodecRegistry> {
    Arc::clone(GLOBAL_REGISTRY.get_or_init(|| Arc::new(CodecRegistry::with_builtins())))
}

fn to_py_err(err: TfsError) -> PyErr {
    match err {
        TfsError::NotFound(m) => PyKeyError::new_err(m),
        TfsError::Query(m) | TfsError::UnknownCodec(m) => PyValueError::new_err(m),
        other => PyRuntimeError::new_err(other.to_string()),
    }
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

fn parse_transform(s: &str) -> PyResult<TransformPolicy> {
    match s.to_ascii_lowercase().as_str() {
        "auto" => Ok(TransformPolicy::Auto),
        "raw" => Ok(TransformPolicy::Raw),
        "tabular" => Ok(TransformPolicy::Tabular),
        "jsonl" => Ok(TransformPolicy::Jsonl),
        "log" | "log_template" => Ok(TransformPolicy::LogTemplate),
        "frontcode" | "front_code" => Ok(TransformPolicy::FrontCode),
        other => Err(PyValueError::new_err(format!(
            "invalid transform '{other}' (expected auto|raw|tabular|jsonl|log|frontcode)"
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
    obj.extract::<Vec<PathBuf>>().map_err(|_| {
        PyValueError::new_err("inputs must be a path (str/Path) or a list of paths")
    })
}

/// Adapter wrapping Python `compress(data, level)` / `decompress(data, raw_len)` callables
/// as a `tfs_core::ByteCodec`.
struct PyByteCodec {
    id: String,
    compress_fn: Py<PyAny>,
    decompress_fn: Py<PyAny>,
}

impl ByteCodec for PyByteCodec {
    fn id(&self) -> &str {
        &self.id
    }

    fn compress(&self, input: &[u8], opts: &CodecOptions) -> tfs_core::Result<Vec<u8>> {
        Python::with_gil(|py| {
            let py_bytes = PyBytes::new(py, input);
            let res = self
                .compress_fn
                .call1(py, (py_bytes, opts.level))
                .map_err(|e| TfsError::Codec {
                    codec: self.id.clone(),
                    message: e.to_string(),
                })?;
            res.extract::<Vec<u8>>(py).map_err(|e| TfsError::Codec {
                codec: self.id.clone(),
                message: format!("compress_fn must return bytes: {e}"),
            })
        })
    }

    fn decompress(&self, input: &[u8], raw_len: usize) -> tfs_core::Result<Vec<u8>> {
        Python::with_gil(|py| {
            let py_bytes = PyBytes::new(py, input);
            let res = self
                .decompress_fn
                .call1(py, (py_bytes, raw_len))
                .map_err(|e| TfsError::Codec {
                    codec: self.id.clone(),
                    message: e.to_string(),
                })?;
            res.extract::<Vec<u8>>(py).map_err(|e| TfsError::Codec {
                codec: self.id.clone(),
                message: format!("decompress_fn must return bytes: {e}"),
            })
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
/// `compress_fn(data: bytes, level: int | None) -> bytes`
/// `decompress_fn(data: bytes, raw_len: int) -> bytes`
#[pyfunction]
fn register_codec(
    codec_id: String,
    compress_fn: Py<PyAny>,
    decompress_fn: Py<PyAny>,
) -> PyResult<()> {
    if codec_id.trim().is_empty() {
        return Err(PyValueError::new_err("codec_id cannot be empty"));
    }
    registry().register(Arc::new(PyByteCodec {
        id: codec_id,
        compress_fn,
        decompress_fn,
    }));
    Ok(())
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
    transform = "auto",
    prefer_queryable = false,
    block_size_kib = 2048,
    chunk_size_kib = 4096,
    enable_dict = true,
    verify = false,
))]
#[allow(clippy::too_many_arguments)]
fn pack(
    py: Python<'_>,
    inputs: &Bound<'_, PyAny>,
    output: PathBuf,
    codec: &str,
    level: Option<i32>,
    mode: &str,
    transform: &str,
    prefer_queryable: bool,
    block_size_kib: usize,
    chunk_size_kib: usize,
    enable_dict: bool,
    verify: bool,
) -> PyResult<Py<PyAny>> {
    let input_paths = extract_paths(inputs)?;
    let opts = PackOptions {
        codec_id: codec.to_string(),
        codec_opts: CodecOptions {
            level,
            ..Default::default()
        },
        mode: parse_mode(mode)?,
        transform_policy: parse_transform(transform)?,
        prefer_queryable,
        solid_block_size: block_size_kib * 1024,
        large_chunk_size: chunk_size_kib * 1024,
        enable_dict,
        verify_after_write: verify,
        ..Default::default()
    };
    let reg = registry();
    let summary = py
        .allow_threads(|| pack_paths(&input_paths, &output, reg, &opts))
        .map_err(to_py_err)?;
    serialize_to_py(py, &summary)
}

/// Unpack all or glob-filtered entries from a `.tfs` archive to `output`.
#[pyfunction]
#[pyo3(signature = (archive, output = PathBuf::from("."), *, globs = None, verify = true))]
fn unpack(
    py: Python<'_>,
    archive: PathBuf,
    output: PathBuf,
    globs: Option<Vec<String>>,
    verify: bool,
) -> PyResult<Py<PyAny>> {
    let reg = registry();
    let globs_v = globs.unwrap_or_default();
    let summary = py
        .allow_threads(|| {
            let arc = Archive::open(&archive, reg)?;
            unpack_archive(&arc, &output, &globs_v, verify)
        })
        .map_err(to_py_err)?;
    serialize_to_py(py, &summary)
}

/// Verify CRC32 checksums and strict SHA-256 digests of a `.tfs` archive.
#[pyfunction]
fn verify(py: Python<'_>, archive: PathBuf) -> PyResult<Py<PyAny>> {
    let reg = registry();
    let report = py
        .allow_threads(|| {
            let arc = Archive::open(&archive, reg)?;
            arc.verify()
        })
        .map_err(to_py_err)?;
    serialize_to_py(py, &report)
}

/// Read-only handle to an opened `.tfs` archive (supports `with tfs.open(path) as arc:`).
#[pyclass(name = "Archive")]
struct PyArchive {
    inner: Arc<Archive>,
}

#[pymethods]
impl PyArchive {
    fn __enter__(slf: Py<Self>) -> Py<Self> {
        slf
    }

    #[pyo3(signature = (_exc_type = None, _exc_val = None, _exc_tb = None))]
    fn __exit__(
        &self,
        _exc_type: Option<&Bound<'_, PyAny>>,
        _exc_val: Option<&Bound<'_, PyAny>>,
        _exc_tb: Option<&Bound<'_, PyAny>>,
    ) -> bool {
        false
    }

    fn __len__(&self) -> usize {
        self.inner.entries().len()
    }

    fn __repr__(&self) -> String {
        format!(
            "Archive(path={:?}, entries={})",
            self.inner.path().display().to_string(),
            self.inner.entries().len()
        )
    }

    /// Return archive summary metadata as a dict.
    fn info(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        let info = archive_info(&self.inner);
        serialize_to_py(py, &info)
    }

    /// Verify block CRC32 checksums and SHA-256 digests.
    fn verify(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        let inner = Arc::clone(&self.inner);
        let rep = py.allow_threads(|| inner.verify()).map_err(to_py_err)?;
        serialize_to_py(py, &rep)
    }

    /// List entries (optionally filtered by glob, kind, or uncompressed size).
    #[pyo3(signature = (glob = None, *, kind = None, min_size = None, max_size = None))]
    fn list(
        &self,
        py: Python<'_>,
        glob: Option<String>,
        kind: Option<&str>,
        min_size: Option<u64>,
        max_size: Option<u64>,
    ) -> PyResult<Py<PyAny>> {
        let parsed_kind = match kind {
            Some(k) => Some(parse_kind(k)?),
            None => None,
        };
        let filter = FindFilter {
            globs: glob.into_iter().collect(),
            kind: parsed_kind,
            min_size,
            max_size,
        };
        let entries = find_entries(&self.inner, &filter).map_err(to_py_err)?;
        serialize_to_py(py, &entries)
    }

    /// Return metadata dict for a single entry (auto-selects sole entry if member is None).
    #[pyo3(signature = (member = None))]
    fn stat(&self, py: Python<'_>, member: Option<&str>) -> PyResult<Py<PyAny>> {
        let (idx, entry) = self
            .inner
            .resolve_single_entry(member)
            .map_err(to_py_err)?;
        let summary = tfs_core::ops::EntrySummary::from_entry(idx, entry);
        serialize_to_py(py, &summary)
    }

    /// Read full raw bytes of an archive entry.
    #[pyo3(signature = (member = None))]
    fn read_bytes<'py>(&self, py: Python<'py>, member: Option<&str>) -> PyResult<Bound<'py, PyBytes>> {
        let (idx, _) = self
            .inner
            .resolve_single_entry(member)
            .map_err(to_py_err)?;
        let inner = Arc::clone(&self.inner);
        let data = py
            .allow_threads(|| inner.read_entry_bytes(idx))
            .map_err(to_py_err)?;
        Ok(PyBytes::new(py, &data))
    }

    /// Read full UTF-8 text of an archive entry.
    #[pyo3(signature = (member = None))]
    fn read_text(&self, py: Python<'_>, member: Option<&str>) -> PyResult<String> {
        let (idx, _) = self
            .inner
            .resolve_single_entry(member)
            .map_err(to_py_err)?;
        let inner = Arc::clone(&self.inner);
        let data = py
            .allow_threads(|| inner.read_entry_bytes(idx))
            .map_err(to_py_err)?;
        Ok(String::from_utf8_lossy(&data).into_owned())
    }

    /// Read first `n` lines as `list[(line_number, text)]`.
    #[pyo3(signature = (member = None, n = 20))]
    fn head(&self, py: Python<'_>, member: Option<&str>, n: u64) -> PyResult<Vec<(u64, String)>> {
        let (idx, _) = self
            .inner
            .resolve_single_entry(member)
            .map_err(to_py_err)?;
        let inner = Arc::clone(&self.inner);
        py.allow_threads(|| head_lines(&inner, idx, n))
            .map_err(to_py_err)
    }

    /// Read last `n` lines as `list[(line_number, text)]`.
    #[pyo3(signature = (member = None, n = 20))]
    fn tail(&self, py: Python<'_>, member: Option<&str>, n: u64) -> PyResult<Vec<(u64, String)>> {
        let (idx, _) = self
            .inner
            .resolve_single_entry(member)
            .map_err(to_py_err)?;
        let inner = Arc::clone(&self.inner);
        py.allow_threads(|| tail_lines(&inner, idx, n))
            .map_err(to_py_err)
    }

    /// Read 1-based inclusive line range `[start..=end]` as `list[(line_number, text)]`.
    #[pyo3(signature = (member = None, start = 1, end = None))]
    fn slice(
        &self,
        py: Python<'_>,
        member: Option<&str>,
        start: u64,
        end: Option<u64>,
    ) -> PyResult<Vec<(u64, String)>> {
        let (idx, _) = self
            .inner
            .resolve_single_entry(member)
            .map_err(to_py_err)?;
        let inner = Arc::clone(&self.inner);
        py.allow_threads(|| slice_lines(&inner, idx, start, end))
            .map_err(to_py_err)
    }

    /// Compute line/word/byte stats (set `fast=True` for O(1) metadata-only lines & bytes).
    #[pyo3(signature = (member = None, *, globs = None, fast = false))]
    fn wc(
        &self,
        py: Python<'_>,
        member: Option<&str>,
        globs: Option<Vec<String>>,
        fast: bool,
    ) -> PyResult<Py<PyAny>> {
        let indices: Vec<usize> = if let Some(m) = member {
            vec![self.inner.resolve_single_entry(Some(m)).map_err(to_py_err)?.0]
        } else if let Some(g) = globs {
            find_entries(
                &self.inner,
                &FindFilter {
                    globs: g,
                    ..Default::default()
                },
            )
            .map_err(to_py_err)?
            .into_iter()
            .map(|e| e.index)
            .collect()
        } else {
            (0..self.inner.entries().len()).collect()
        };
        let inner = Arc::clone(&self.inner);
        let stats = py
            .allow_threads(|| wc_entries(&inner, &indices, !fast))
            .map_err(to_py_err)?;
        serialize_to_py(py, &stats)
    }

    /// Search archive entries with regex or fixed literal strings.
    #[pyo3(signature = (
        pattern,
        *,
        member = None,
        globs = None,
        fixed_strings = false,
        ignore_case = false,
        context = 0,
        files_with_matches = false,
        max_matches = None,
    ))]
    #[allow(clippy::too_many_arguments)]
    fn grep(
        &self,
        py: Python<'_>,
        pattern: String,
        member: Option<String>,
        globs: Option<Vec<String>>,
        fixed_strings: bool,
        ignore_case: bool,
        context: usize,
        files_with_matches: bool,
        max_matches: Option<usize>,
    ) -> PyResult<Py<PyAny>> {
        let opts = GrepOptions {
            pattern,
            fixed_string: fixed_strings,
            ignore_case,
            context,
            files_with_matches,
            max_matches,
            globs: globs.unwrap_or_default(),
            member,
        };
        let inner = Arc::clone(&self.inner);
        let rep = py
            .allow_threads(|| grep_archive(&inner, &opts))
            .map_err(to_py_err)?;
        serialize_to_py(py, &rep)
    }

    /// Inspect CSV/TSV columns or JSONL keys & shapes (O(1) metadata-only when transformed).
    #[pyo3(signature = (member = None))]
    fn schema(&self, py: Python<'_>, member: Option<&str>) -> PyResult<Py<PyAny>> {
        let (idx, _) = self
            .inner
            .resolve_single_entry(member)
            .map_err(to_py_err)?;
        let inner = Arc::clone(&self.inner);
        let sc = py
            .allow_threads(|| inspect_schema(&inner, idx))
            .map_err(to_py_err)?;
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
        limit: Option<usize>,
    ) -> PyResult<Py<PyAny>> {
        let (idx, _) = self
            .inner
            .resolve_single_entry(member)
            .map_err(to_py_err)?;
        let opts = QueryOptions {
            select: select.unwrap_or_default(),
            where_expr: r#where,
            limit,
        };
        let inner = Arc::clone(&self.inner);
        let res = py
            .allow_threads(|| query_entry(&inner, idx, &opts))
            .map_err(to_py_err)?;

        let out = PyList::empty(py);
        for row in &res.rows {
            let d = PyDict::new(py);
            for (col, val) in res.columns.iter().zip(row.iter()) {
                d.set_item(col, json_to_py(py, val)?)?;
            }
            out.append(d)?;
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
        limit: Option<usize>,
    ) -> PyResult<Py<PyAny>> {
        let (idx, _) = self
            .inner
            .resolve_single_entry(member)
            .map_err(to_py_err)?;
        let opts = QueryOptions {
            select: select.unwrap_or_default(),
            where_expr: r#where,
            limit,
        };
        let inner = Arc::clone(&self.inner);
        let res = py
            .allow_threads(|| query_entry(&inner, idx, &opts))
            .map_err(to_py_err)?;
        serialize_to_py(py, &res)
    }

    /// Read selected columns as a columnar `dict[str, list]` (ready for pandas/polars/pyarrow/duckdb).
    #[pyo3(signature = (member = None, *, columns = None, r#where = None, limit = None))]
    fn read_columns(
        &self,
        py: Python<'_>,
        member: Option<&str>,
        columns: Option<Vec<String>>,
        r#where: Option<String>,
        limit: Option<usize>,
    ) -> PyResult<Py<PyAny>> {
        let (idx, _) = self
            .inner
            .resolve_single_entry(member)
            .map_err(to_py_err)?;
        let opts = QueryOptions {
            select: columns.unwrap_or_default(),
            where_expr: r#where,
            limit,
        };
        let inner = Arc::clone(&self.inner);
        let (col_map, _stats) = py
            .allow_threads(|| read_columns(&inner, idx, &opts))
            .map_err(to_py_err)?;

        let dict = PyDict::new(py);
        for (k, vals) in &col_map {
            let list = PyList::empty(py);
            for v in vals {
                list.append(json_to_py(py, v)?)?;
            }
            dict.set_item(k, list)?;
        }
        Ok(dict.into_any().unbind())
    }
}

/// Open a `.tfs` archive for direct reading, searching, and querying.
#[pyfunction]
fn open(py: Python<'_>, path: PathBuf) -> PyResult<PyArchive> {
    let reg = registry();
    let inner = py
        .allow_threads(|| Archive::open(&path, reg))
        .map_err(to_py_err)?;
    Ok(PyArchive {
        inner: Arc::new(inner),
    })
}

#[pymodule]
fn tfs(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<PyArchive>()?;
    m.add_function(wrap_pyfunction!(list_codecs, m)?)?;
    m.add_function(wrap_pyfunction!(register_codec, m)?)?;
    m.add_function(wrap_pyfunction!(pack, m)?)?;
    m.add_function(wrap_pyfunction!(unpack, m)?)?;
    m.add_function(wrap_pyfunction!(verify, m)?)?;
    m.add_function(wrap_pyfunction!(open, m)?)?;
    Ok(())
}
