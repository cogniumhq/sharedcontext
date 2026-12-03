//! `parquet` v1: the archive's record format (cargo feature `parquet`): Parquet with pinned writer
//! settings and a manifest. A Vortex copy, if one is ever added, is a rebuildable cache and
//! never the archive of record.
//!
//! One file per segment, one row per archived event in seq order, one row group:
//!
//! | # | column | Arrow type | null | Parquet encoding |
//! |---|---|---|---|---|
//! | 0 | `seq` | UInt64 | no | DELTA_BINARY_PACKED |
//! | 1 | `received_at_ms` | UInt64 | no | DELTA_BINARY_PACKED |
//! | 2 | `id` | FixedSizeBinary(32) | no | PLAIN |
//! | 3 | `pubkey` | FixedSizeBinary(32) | no | PLAIN |
//! | 4 | `kind` | UInt32 | no | DELTA_BINARY_PACKED |
//! | 5 | `created_at` | Int64 | no | DELTA_BINARY_PACKED |
//! | 6 | `type` | Dictionary(Int32, Utf8) | no | dictionary |
//! | 7 | `node` | Dictionary(Int32, Utf8) | yes | dictionary |
//! | 8 | `project` | Dictionary(Int32, Utf8) | no | dictionary |
//! | 9 | `client_id` | Utf8 | yes | DELTA_LENGTH_BYTE_ARRAY |
//! | 10 | `tags_json` | Utf8 | no | DELTA_LENGTH_BYTE_ARRAY |
//! | 11 | `content` | Utf8 | no | DELTA_LENGTH_BYTE_ARRAY |
//! | 12 | `sig` | FixedSizeBinary(64) | no | PLAIN |
//! | 13 | `frame` | Binary | no | DELTA_LENGTH_BYTE_ARRAY |
//!
//! `frame` holds the exact bytes the hot store held, and it is the authority: reads return the
//! records decoded from it, so verification stays byte-identical with the hot store. The other
//! columns are taken from the frame for queries and pruning; the archiver checks each of them
//! against the frame before the tombstone ([`SegmentFormat::verify_object`]). Events whose
//! `id`, `pubkey` or `sig` are not hex of the column's width (placeholder signatures) are refused:
//! archive such a store as `jsonl`.
//!
//! The writer settings are pinned in code ([`writer_properties`]) and repeated in every manifest
//! ([`pinned_settings`]); [`SegmentFormat::check`] reads them back from the footer. The footer's
//! `created_by` is fixed and nothing time- or build-dependent is written, so the same records give
//! the same bytes and the same digest.

use crate::retention::format::{ArchivedRecord, SegmentFormat, SegmentInfo};
use crate::retention::manifest::WriterSettings;
use crate::retention::RetentionError;
use arrow_array::builder::{BinaryBuilder, FixedSizeBinaryBuilder, StringBuilder, StringDictionaryBuilder};
use arrow_array::cast::AsArray;
use arrow_array::types::{Int32Type, UInt32Type, UInt64Type, Int64Type};
use arrow_array::{Array, ArrayRef, BooleanArray, Int64Array, RecordBatch, UInt32Array, UInt64Array};
use arrow_schema::{ArrowError, DataType, Field, Schema, SchemaRef};
use bytes::Bytes;
use parquet::arrow::arrow_reader::{ArrowPredicateFn, ArrowReaderMetadata, ArrowReaderOptions, ParquetRecordBatchReader, ParquetRecordBatchReaderBuilder, RowFilter, RowSelection, RowSelector};
use parquet::arrow::arrow_writer::ArrowWriterOptions;
use parquet::arrow::{ArrowSchemaConverter, ArrowWriter, ProjectionMask};
use parquet::basic::{Compression, Encoding, ZstdLevel};
use parquet::file::metadata::{KeyValue, PageIndexPolicy, ParquetMetaData, ParquetMetaDataReader, SortingColumn};
use parquet::file::page_index::column_index::ColumnIndexMetaData;
use parquet::file::properties::{EnabledStatistics, WriterProperties, WriterVersion};
use parquet::schema::types::ColumnPath;
use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock};

pub const FORMAT: &str = "parquet";
pub const FORMAT_VERSION: u32 = 1;
pub const EXTENSION: &str = "parquet";
/// The footer's `created_by`: fixed, so files carry no library build string. Written into
/// archived segments (whose bytes are pinned): a stored identifier; changing it
/// changes every archive written after.
pub const CREATED_BY: &str = "sharedcontext-retention parquet v1";
pub const ZSTD_LEVEL: i32 = 3;
/// One row group per segment, of at most this many rows (the default segment cap).
pub const MAX_ROWS_PER_ROW_GROUP: usize = 10_000;
pub const DATA_PAGE_ROW_LIMIT: usize = 256;
pub const WRITE_BATCH_SIZE: usize = 256;
pub const DATA_PAGE_SIZE_LIMIT: usize = 1024 * 1024;
pub const DICTIONARY_PAGE_SIZE_LIMIT: usize = 1024 * 1024;
pub const TRUNCATE_LENGTH: usize = 64;

/// Column names in schema order (leaf index = position).
pub const COLUMNS: [&str; 14] = ["seq", "received_at_ms", "id", "pubkey", "kind", "created_at", "type", "node", "project", "client_id", "tags_json", "content", "sig", "frame"];
/// The only columns written with a dictionary.
pub const DICTIONARY_COLUMNS: [&str; 3] = ["type", "node", "project"];

const SEQ: usize = 0;
const RECEIVED: usize = 1;
const ID: usize = 2;
const PUBKEY: usize = 3;
const KIND: usize = 4;
const CREATED: usize = 5;
const TYPE: usize = 6;
const NODE: usize = 7;
const PROJECT: usize = 8;
const CLIENT: usize = 9;
const TAGS: usize = 10;
const CONTENT: usize = 11;
const SIG: usize = 12;
const FRAME: usize = 13;

fn is_dictionary(col: usize) -> bool {
    matches!(col, TYPE | NODE | PROJECT)
}

/// The value encoding of each column (for a dictionary column: its fallback encoding).
fn column_encoding(col: usize) -> Encoding {
    match col {
        SEQ | RECEIVED | KIND | CREATED => Encoding::DELTA_BINARY_PACKED,
        ID | PUBKEY | SIG => Encoding::PLAIN,
        _ => Encoding::DELTA_LENGTH_BYTE_ARRAY,
    }
}

fn encoding_name(e: Encoding) -> &'static str {
    match e {
        Encoding::PLAIN => "PLAIN",
        Encoding::DELTA_BINARY_PACKED => "DELTA_BINARY_PACKED",
        Encoding::DELTA_LENGTH_BYTE_ARRAY => "DELTA_LENGTH_BYTE_ARRAY",
        _ => "OTHER",
    }
}

fn dict_utf8() -> DataType {
    DataType::Dictionary(Box::new(DataType::Int32), Box::new(DataType::Utf8))
}

/// The Arrow schema of a segment file (and the one every read asks for).
pub fn schema() -> SchemaRef {
    static S: OnceLock<SchemaRef> = OnceLock::new();
    S.get_or_init(|| {
        Arc::new(Schema::new(vec![
            Field::new("seq", DataType::UInt64, false),
            Field::new("received_at_ms", DataType::UInt64, false),
            Field::new("id", DataType::FixedSizeBinary(32), false),
            Field::new("pubkey", DataType::FixedSizeBinary(32), false),
            Field::new("kind", DataType::UInt32, false),
            Field::new("created_at", DataType::Int64, false),
            Field::new("type", dict_utf8(), false),
            Field::new("node", dict_utf8(), true),
            Field::new("project", dict_utf8(), false),
            Field::new("client_id", DataType::Utf8, true),
            Field::new("tags_json", DataType::Utf8, false),
            Field::new("content", DataType::Utf8, false),
            Field::new("sig", DataType::FixedSizeBinary(64), false),
            Field::new("frame", DataType::Binary, false),
        ]))
    })
    .clone()
}

/// The pinned writer settings, as written into every manifest. [`writer_properties`] is built from
/// the same constants; [`SegmentFormat::check`] reads them back from each file's footer.
pub fn pinned_settings() -> WriterSettings {
    WriterSettings {
        writer_version: 2,
        compression: "zstd".into(),
        compression_level: ZSTD_LEVEL,
        row_groups_per_segment: 1,
        max_rows_per_row_group: MAX_ROWS_PER_ROW_GROUP as u64,
        data_page_row_limit: DATA_PAGE_ROW_LIMIT as u64,
        write_batch_size: WRITE_BATCH_SIZE as u64,
        data_page_size_limit: DATA_PAGE_SIZE_LIMIT as u64,
        dictionary_page_size_limit: DICTIONARY_PAGE_SIZE_LIMIT as u64,
        dictionary_columns: DICTIONARY_COLUMNS.iter().map(|c| c.to_string()).collect(),
        column_encodings: COLUMNS.iter().enumerate().map(|(i, c)| (c.to_string(), encoding_name(column_encoding(i)).to_string())).collect(),
        statistics: "page".into(),
        page_index: true,
        statistics_truncate_length: TRUNCATE_LENGTH as u64,
        column_index_truncate_length: TRUNCATE_LENGTH as u64,
        bloom_filters: false,
        sorted_by: vec!["seq".into()],
        created_by: CREATED_BY.into(),
        arrow_schema_metadata: false,
    }
}

fn key_values(info: &SegmentInfo) -> Vec<KeyValue> {
    [
        ("format", FORMAT.to_string()),
        ("format_version", FORMAT_VERSION.to_string()),
        ("segment_id", info.segment_id.clone()),
        ("first_seq", info.first_seq.to_string()),
        ("last_seq", info.last_seq.to_string()),
        ("policy_hash", info.policy_hash.clone()),
    ]
    .into_iter()
    .map(|(k, v)| KeyValue::new(k.to_string(), v))
    .collect()
}

/// The pinned writer properties of a segment file. Every setting that shapes the bytes is set
/// explicitly, so a library upgrade cannot change them through its defaults.
pub fn writer_properties(info: &SegmentInfo) -> WriterProperties {
    let mut b = WriterProperties::builder()
        .set_writer_version(WriterVersion::PARQUET_2_0)
        .set_created_by(CREATED_BY.to_string())
        .set_compression(Compression::ZSTD(ZstdLevel::try_new(ZSTD_LEVEL).expect("valid zstd level")))
        .set_max_row_group_row_count(Some(MAX_ROWS_PER_ROW_GROUP))
        .set_max_row_group_bytes(None)
        .set_write_batch_size(WRITE_BATCH_SIZE)
        .set_data_page_row_count_limit(DATA_PAGE_ROW_LIMIT)
        .set_data_page_size_limit(DATA_PAGE_SIZE_LIMIT)
        .set_dictionary_page_size_limit(DICTIONARY_PAGE_SIZE_LIMIT)
        .set_dictionary_enabled(false)
        .set_statistics_enabled(EnabledStatistics::Page)
        .set_write_page_header_statistics(false)
        .set_statistics_truncate_length(Some(TRUNCATE_LENGTH))
        .set_column_index_truncate_length(Some(TRUNCATE_LENGTH))
        .set_offset_index_disabled(false)
        .set_bloom_filter_enabled(false)
        .set_coerce_types(false)
        .set_write_row_group_number_distinct_values(false)
        .set_write_path_in_schema(true)
        .set_content_defined_chunking(None)
        .set_data_page_v2_compression_ratio_threshold(1.0)
        .set_sorting_columns(Some(vec![SortingColumn { column_idx: SEQ as i32, descending: false, nulls_first: false }]))
        .set_key_value_metadata(Some(key_values(info)));
    for (i, c) in COLUMNS.iter().enumerate() {
        let path = ColumnPath::from(*c);
        b = b.set_column_encoding(path.clone(), column_encoding(i));
        if is_dictionary(i) {
            b = b.set_column_dictionary_enabled(path, true);
        }
    }
    b.build()
}

fn pq(e: impl std::fmt::Display) -> RetentionError {
    RetentionError::Format(format!("parquet: {e}"))
}

fn hex_fixed<const N: usize>(seq: u64, what: &str, s: &str) -> Result<[u8; N], RetentionError> {
    let mut out = [0u8; N];
    hex::decode_to_slice(s, &mut out).map_err(|_| RetentionError::Format(format!("parquet v1: seq {seq}: {what} is not {N} bytes of hex (archive this store as jsonl)")))?;
    Ok(out)
}

fn tags_json(r: &ArchivedRecord) -> String {
    serde_json::to_string(&r.event.tags).expect("tags serialize")
}

/// The record batch of `records` in the segment schema.
fn batch(records: &[ArchivedRecord]) -> Result<RecordBatch, RetentionError> {
    let n = records.len();
    let (mut seq, mut received, mut kind, mut created) = (Vec::with_capacity(n), Vec::with_capacity(n), Vec::with_capacity(n), Vec::with_capacity(n));
    let mut id = FixedSizeBinaryBuilder::with_capacity(n, 32);
    let mut pubkey = FixedSizeBinaryBuilder::with_capacity(n, 32);
    let mut sig = FixedSizeBinaryBuilder::with_capacity(n, 64);
    let mut ty = StringDictionaryBuilder::<Int32Type>::new();
    let mut node = StringDictionaryBuilder::<Int32Type>::new();
    let mut project = StringDictionaryBuilder::<Int32Type>::new();
    let mut client = StringBuilder::with_capacity(n, n * 24);
    let mut tags = StringBuilder::with_capacity(n, n * 160);
    let mut content = StringBuilder::with_capacity(n, n * 96);
    let mut frame = BinaryBuilder::with_capacity(n, n * 640);
    for r in records {
        let ev = &r.event;
        let missing = |what: &str| RetentionError::Format(format!("parquet v1: seq {}: no {what} tag", r.seq));
        seq.push(r.seq);
        received.push(r.received_at_ms);
        id.append_value(hex_fixed::<32>(r.seq, "id", &ev.id)?).map_err(pq)?;
        pubkey.append_value(hex_fixed::<32>(r.seq, "pubkey", &ev.pubkey)?).map_err(pq)?;
        kind.push(ev.kind);
        created.push(i64::try_from(ev.created_at).map_err(|_| RetentionError::Format(format!("parquet v1: seq {}: created_at out of range", r.seq)))?);
        ty.append_value(ev.event_type().ok_or_else(|| missing("type"))?);
        node.append_option(ev.node_id());
        project.append_value(ev.project_id().ok_or_else(|| missing("project"))?);
        client.append_option(ev.client_id());
        tags.append_value(tags_json(r));
        content.append_value(&ev.content);
        sig.append_value(hex_fixed::<64>(r.seq, "sig", &ev.sig)?).map_err(pq)?;
        frame.append_value(r.frame());
    }
    let cols: Vec<ArrayRef> = vec![
        Arc::new(UInt64Array::from(seq)),
        Arc::new(UInt64Array::from(received)),
        Arc::new(id.finish()),
        Arc::new(pubkey.finish()),
        Arc::new(UInt32Array::from(kind)),
        Arc::new(Int64Array::from(created)),
        Arc::new(ty.finish()),
        Arc::new(node.finish()),
        Arc::new(project.finish()),
        Arc::new(client.finish()),
        Arc::new(tags.finish()),
        Arc::new(content.finish()),
        Arc::new(sig.finish()),
        Arc::new(frame.finish()),
    ];
    RecordBatch::try_new(schema(), cols).map_err(pq)
}

/// Writes `records` with explicit properties (the format uses [`writer_properties`]; tests use
/// this to produce files that break the pinned set).
pub fn write_with(records: &[ArchivedRecord], props: WriterProperties) -> Result<Vec<u8>, RetentionError> {
    let b = batch(records)?;
    let mut out = Vec::with_capacity(records.len() * 400 + 4096);
    let opts = ArrowWriterOptions::new().with_properties(props).with_skip_arrow_metadata(true);
    let mut w = ArrowWriter::try_new_with_options(&mut out, b.schema(), opts).map_err(pq)?;
    w.write(&b).map_err(pq)?;
    w.close().map_err(pq)?;
    Ok(out)
}

/// The footer of a Parquet file held in memory (no page index).
fn footer(bytes: &[u8]) -> Result<ParquetMetaData, RetentionError> {
    let len = bytes.len();
    if len < 12 || &bytes[..4] != b"PAR1" || &bytes[len - 4..] != b"PAR1" {
        return Err(RetentionError::Format("parquet: not a parquet file".into()));
    }
    let n = u32::from_le_bytes(bytes[len - 8..len - 4].try_into().unwrap()) as usize;
    if n + 12 > len {
        return Err(RetentionError::Format("parquet: footer length exceeds the file".into()));
    }
    ParquetMetaDataReader::decode_metadata(&bytes[len - 8 - n..len - 8]).map_err(pq)
}

fn expected_parquet_schema() -> &'static parquet::schema::types::SchemaDescriptor {
    static S: OnceLock<parquet::schema::types::SchemaDescriptor> = OnceLock::new();
    S.get_or_init(|| ArrowSchemaConverter::new().convert(&schema()).expect("the segment schema converts"))
}

/// The footer agrees with `info` and with the pinned writer settings.
fn check_metadata(md: &ParquetMetaData, info: &SegmentInfo) -> Result<(), String> {
    let fm = md.file_metadata();
    if fm.version() != 2 {
        return Err(format!("writer version {}, pinned 2", fm.version()));
    }
    if fm.created_by() != Some(CREATED_BY) {
        return Err(format!("created_by {:?}, pinned {CREATED_BY:?}", fm.created_by()));
    }
    let want: BTreeMap<String, Option<String>> = key_values(info).into_iter().map(|kv| (kv.key, kv.value)).collect();
    let got: BTreeMap<String, Option<String>> = fm.key_value_metadata().map(|v| v.iter().map(|kv| (kv.key.clone(), kv.value.clone())).collect()).unwrap_or_default();
    if got != want {
        return Err(format!("key-value metadata {got:?}, expected {want:?}"));
    }
    if fm.schema() != expected_parquet_schema().root_schema() {
        return Err("schema differs from the segment schema".into());
    }
    if fm.num_rows() as u64 != info.count {
        return Err(format!("{} rows, the archive says {}", fm.num_rows(), info.count));
    }
    if md.num_row_groups() != 1 {
        return Err(format!("{} row groups, pinned 1", md.num_row_groups()));
    }
    let rg = md.row_group(0);
    if rg.num_rows() as usize > MAX_ROWS_PER_ROW_GROUP {
        return Err(format!("row group of {} rows, pinned at most {MAX_ROWS_PER_ROW_GROUP}", rg.num_rows()));
    }
    let sorted = vec![SortingColumn { column_idx: SEQ as i32, descending: false, nulls_first: false }];
    if rg.sorting_columns() != Some(&sorted) {
        return Err(format!("sorting columns {:?}, pinned seq ascending", rg.sorting_columns()));
    }
    for (i, c) in rg.columns().iter().enumerate() {
        let name = COLUMNS[i];
        if !matches!(c.compression(), Compression::ZSTD(_)) {
            return Err(format!("{name}: codec {:?}, pinned zstd", c.compression()));
        }
        if c.statistics().is_none() || c.column_index_offset().is_none() || c.offset_index_offset().is_none() {
            return Err(format!("{name}: statistics or page index missing"));
        }
        if c.bloom_filter_offset().is_some() {
            return Err(format!("{name}: bloom filter written"));
        }
        let encodings: Vec<Encoding> = c.encodings().collect();
        let has_dict = c.dictionary_page_offset().is_some() || encodings.contains(&Encoding::RLE_DICTIONARY);
        if has_dict != is_dictionary(i) {
            return Err(format!("{name}: dictionary {has_dict}, pinned {}", is_dictionary(i)));
        }
        if !is_dictionary(i) && !encodings.contains(&column_encoding(i)) {
            return Err(format!("{name}: encodings {encodings:?}, pinned {:?}", column_encoding(i)));
        }
    }
    Ok(())
}

fn options(policy: PageIndexPolicy) -> ArrowReaderOptions {
    ArrowReaderOptions::new().with_schema(schema()).with_page_index_policy(policy)
}

fn collect_records(reader: ParquetRecordBatchReader, out: &mut Vec<ArchivedRecord>) -> Result<(), RetentionError> {
    for b in reader {
        let b = b.map_err(pq)?;
        let seqs = b.column(0).as_primitive::<UInt64Type>();
        let frames = b.column(1).as_binary::<i32>();
        for i in 0..b.num_rows() {
            let seq = seqs.value(i);
            if out.last().map(|r| r.seq >= seq).unwrap_or(false) {
                return Err(RetentionError::Corrupt(format!("parquet: seq {seq} out of order")));
            }
            out.push(ArchivedRecord::from_frame(seq, frames.value(i))?);
        }
    }
    Ok(())
}

/// How [`ParquetV1::read_node`] finds a node's rows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NodeRead {
    /// Row-group statistics on `node` skip row groups that cannot hold it, the page index
    /// (column index + offset index) selects the pages that can, and the decoded `node` column
    /// filters the selected rows. `frame` is decoded only for the matching rows' pages.
    Pruned,
    /// No statistics, no page index: the whole `node` column is decoded and filtered.
    ColumnFilter,
}

/// What a by-node read touched.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NodeReadStats {
    pub row_groups: usize,
    pub row_groups_skipped: usize,
    /// Data pages of `node` in the row groups read, and those the page index kept.
    pub node_pages: usize,
    pub node_pages_selected: usize,
    /// Rows handed to the column filter, and rows that matched.
    pub rows_selected: usize,
    pub rows_matched: usize,
}

/// `value` cannot lie in `[min, max]` (truncated bounds stay bounds, so this is safe).
fn outside(min: Option<&[u8]>, max: Option<&[u8]>, value: &[u8]) -> bool {
    min.map(|m| value < m).unwrap_or(false) || max.map(|m| value > m).unwrap_or(false)
}

/// `node == target` over a `node` batch column (dictionary: compared once per dictionary value).
fn node_mask(col: &ArrayRef, target: &str) -> Result<BooleanArray, ArrowError> {
    if let Some(d) = col.as_dictionary_opt::<Int32Type>() {
        let values = d.values().as_string_opt::<i32>().ok_or_else(|| ArrowError::SchemaError("node dictionary is not utf8".into()))?;
        let hits: Vec<bool> = (0..values.len()).map(|i| !values.is_null(i) && values.value(i) == target).collect();
        return Ok(d.keys().iter().map(|k| Some(k.map(|k| hits[k as usize]).unwrap_or(false))).collect());
    }
    let s = col.as_string_opt::<i32>().ok_or_else(|| ArrowError::SchemaError("node column is not utf8".into()))?;
    Ok(s.iter().map(|v| Some(v == Some(target))).collect())
}

/// `parquet` v1 (see the module doc).
#[derive(Clone, Copy, Debug, Default)]
pub struct ParquetV1;

impl ParquetV1 {
    /// The records of `node` in a segment file, in seq order, and what the read touched.
    pub fn read_node(&self, data: &Bytes, node: &str, how: NodeRead) -> Result<(Vec<ArchivedRecord>, NodeReadStats), RetentionError> {
        let policy = if how == NodeRead::Pruned { PageIndexPolicy::Optional } else { PageIndexPolicy::Skip };
        let meta = ArrowReaderMetadata::load(data, options(policy)).map_err(pq)?;
        let md = meta.metadata().clone();
        let mut st = NodeReadStats::default();
        let mut row_groups = vec![];
        let mut selectors: Vec<RowSelector> = vec![];
        let target = node.as_bytes();
        for rg in 0..md.num_row_groups() {
            st.row_groups += 1;
            let rgm = md.row_group(rg);
            let rows = rgm.num_rows() as usize;
            if how == NodeRead::ColumnFilter {
                row_groups.push(rg);
                continue;
            }
            if let Some(s) = rgm.column(NODE).statistics() {
                if outside(s.min_bytes_opt(), s.max_bytes_opt(), target) || s.null_count_opt() == Some(rows as u64) {
                    st.row_groups_skipped += 1;
                    continue;
                }
            }
            row_groups.push(rg);
            let pi = md.page_index_for_row_group(rg);
            match (pi.column_index(NODE), pi.page_locations(NODE)) {
                (Some(ColumnIndexMetaData::BYTE_ARRAY(ci)), Some(locs)) => {
                    st.node_pages += locs.len();
                    let mut cursor = 0usize;
                    for (p, loc) in locs.iter().enumerate() {
                        let start = loc.first_row_index as usize;
                        let end = locs.get(p + 1).map(|l| l.first_row_index as usize).unwrap_or(rows);
                        if ci.is_null_page(p) || outside(ci.min_value(p), ci.max_value(p), target) {
                            continue;
                        }
                        if start > cursor {
                            selectors.push(RowSelector::skip(start - cursor));
                        }
                        selectors.push(RowSelector::select(end - start));
                        cursor = end;
                        st.node_pages_selected += 1;
                    }
                    if rows > cursor {
                        selectors.push(RowSelector::skip(rows - cursor));
                    }
                }
                _ => {
                    // no page index for this row group: keep all of it
                    st.node_pages += 1;
                    st.node_pages_selected += 1;
                    selectors.push(RowSelector::select(rows));
                }
            }
        }
        let mut out = vec![];
        if row_groups.is_empty() {
            return Ok((out, st));
        }
        let mut b = ParquetRecordBatchReaderBuilder::new_with_metadata(data.clone(), meta);
        if how == NodeRead::Pruned {
            let sel = RowSelection::from(selectors);
            st.rows_selected = sel.row_count();
            if st.rows_selected == 0 {
                return Ok((out, st));
            }
            b = b.with_row_selection(sel);
        } else {
            st.rows_selected = row_groups.iter().map(|rg| md.row_group(*rg).num_rows() as usize).sum();
        }
        let want = node.to_string();
        let pred = ArrowPredicateFn::new(ProjectionMask::leaves(b.parquet_schema(), [NODE]), move |batch: RecordBatch| node_mask(batch.column(0), &want));
        let projection = ProjectionMask::leaves(b.parquet_schema(), [SEQ, FRAME]);
        let reader = b.with_row_groups(row_groups).with_projection(projection).with_row_filter(RowFilter::new(vec![Box::new(pred)])).build().map_err(pq)?;
        collect_records(reader, &mut out)?;
        for r in &out {
            if r.event.node_id() != Some(node) {
                return Err(RetentionError::Corrupt(format!("parquet: seq {}: the node column says {node}, the frame says {:?}", r.seq, r.event.node_id())));
            }
        }
        st.rows_matched = out.len();
        Ok((out, st))
    }
}

impl SegmentFormat for ParquetV1 {
    fn format(&self) -> &str {
        FORMAT
    }
    fn format_version(&self) -> u32 {
        FORMAT_VERSION
    }
    fn extension(&self) -> &str {
        EXTENSION
    }
    fn writer_settings(&self) -> Option<WriterSettings> {
        Some(pinned_settings())
    }

    fn encode(&self, records: &[ArchivedRecord], info: &SegmentInfo) -> Result<Vec<u8>, RetentionError> {
        if records.is_empty() || records.len() > MAX_ROWS_PER_ROW_GROUP {
            return Err(RetentionError::Format(format!("parquet v1: a segment holds 1..={MAX_ROWS_PER_ROW_GROUP} events, got {}", records.len())));
        }
        if records.windows(2).any(|w| w[0].seq >= w[1].seq) {
            return Err(RetentionError::Format("parquet v1: seqs must strictly increase".into()));
        }
        let (first, last) = (records[0].seq, records[records.len() - 1].seq);
        if (info.first_seq, info.last_seq, info.count) != (first, last, records.len() as u64) {
            return Err(RetentionError::Format(format!("parquet v1: segment info {info:?} does not describe seqs {first}..={last} ({} events)", records.len())));
        }
        write_with(records, writer_properties(info))
    }

    fn decode(&self, bytes: &[u8]) -> Result<Vec<ArchivedRecord>, RetentionError> {
        let data = Bytes::copy_from_slice(bytes);
        let meta = ArrowReaderMetadata::load(&data, options(PageIndexPolicy::Skip)).map_err(pq)?;
        let b = ParquetRecordBatchReaderBuilder::new_with_metadata(data, meta);
        let projection = ProjectionMask::leaves(b.parquet_schema(), [SEQ, FRAME]);
        let mut out = Vec::with_capacity(b.metadata().file_metadata().num_rows().max(0) as usize);
        collect_records(b.with_projection(projection).build().map_err(pq)?, &mut out)?;
        Ok(out)
    }

    fn check(&self, bytes: &[u8], info: &SegmentInfo) -> Result<(), RetentionError> {
        let md = footer(bytes)?;
        check_metadata(&md, info).map_err(|e| RetentionError::Format(format!("{}: parquet v1: {e}", info.segment_id)))
    }

    fn verify_object(&self, bytes: &[u8], records: &[ArchivedRecord]) -> Result<(), RetentionError> {
        let data = Bytes::copy_from_slice(bytes);
        let reader = ParquetRecordBatchReaderBuilder::try_new_with_options(data, options(PageIndexPolicy::Skip)).map_err(pq)?.build().map_err(pq)?;
        let mut rows = records.iter();
        for b in reader {
            let b = b.map_err(pq)?;
            let c = |i: usize| b.column(i);
            let (seq, received) = (c(SEQ).as_primitive::<UInt64Type>(), c(RECEIVED).as_primitive::<UInt64Type>());
            let (id, pubkey, sig) = (c(ID).as_fixed_size_binary(), c(PUBKEY).as_fixed_size_binary(), c(SIG).as_fixed_size_binary());
            let kind = c(KIND).as_primitive::<UInt32Type>();
            let created = c(CREATED).as_primitive::<Int64Type>();
            let dict = |col: usize, i: usize| -> Option<&str> {
                let d = c(col).as_dictionary::<Int32Type>();
                (!d.is_null(i)).then(|| d.values().as_string::<i32>().value(d.keys().value(i) as usize))
            };
            let (client, tags, content) = (c(CLIENT).as_string::<i32>(), c(TAGS).as_string::<i32>(), c(CONTENT).as_string::<i32>());
            let frame = c(FRAME).as_binary::<i32>();
            for i in 0..b.num_rows() {
                let r = rows.next().ok_or_else(|| RetentionError::Verify("parquet: more rows than records".into()))?;
                let ev = &r.event;
                let bad = |col: &str| Err(RetentionError::Verify(format!("parquet: seq {}: column {col} differs from the frame", r.seq)));
                if seq.value(i) != r.seq {
                    return bad("seq");
                }
                if received.value(i) != r.received_at_ms {
                    return bad("received_at_ms");
                }
                if id.value(i) != hex_fixed::<32>(r.seq, "id", &ev.id)? {
                    return bad("id");
                }
                if pubkey.value(i) != hex_fixed::<32>(r.seq, "pubkey", &ev.pubkey)? {
                    return bad("pubkey");
                }
                if kind.value(i) != ev.kind {
                    return bad("kind");
                }
                if created.value(i) != ev.created_at as i64 {
                    return bad("created_at");
                }
                if dict(TYPE, i) != ev.event_type() {
                    return bad("type");
                }
                if dict(NODE, i) != ev.node_id() {
                    return bad("node");
                }
                if dict(PROJECT, i) != ev.project_id() {
                    return bad("project");
                }
                if (!client.is_null(i)).then(|| client.value(i)) != ev.client_id() {
                    return bad("client_id");
                }
                if tags.value(i) != tags_json(r) {
                    return bad("tags_json");
                }
                if content.value(i) != ev.content {
                    return bad("content");
                }
                if sig.value(i) != hex_fixed::<64>(r.seq, "sig", &ev.sig)? {
                    return bad("sig");
                }
                if frame.value(i) != r.frame().as_slice() {
                    return bad("frame");
                }
            }
        }
        if rows.next().is_some() {
            return Err(RetentionError::Verify("parquet: fewer rows than records".into()));
        }
        Ok(())
    }

    fn decode_node(&self, bytes: &Bytes, node: &str) -> Result<Option<Vec<ArchivedRecord>>, RetentionError> {
        Ok(Some(self.read_node(bytes, node, NodeRead::Pruned)?.0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::retention::format::JsonlFormat;
    use crate::retention::manifest::{segment_id, ArchiveManifest, MANIFEST_VERSION};
    use crate::work::envelope::EventBuilder;
    use crate::work::fixture::{AGENT_A, AGENT_B};

    /// Signed events over `nodes` nodes, interleaved, some without a node; seqs from 101.
    fn records(n: u64, nodes: u64) -> Vec<ArchivedRecord> {
        let signers = crate::store::testkit::fixture_signers();
        (0..n)
            .map(|i| {
                let actor = if i % 3 == 0 { AGENT_B } else { AGENT_A };
                let mut b = EventBuilder::new(actor, 1_761_300_000 + i, "note.added", "pj_x", &format!("c{i:06}")).content(serde_json::json!({"layer": "working", "text": format!("line {i}\nbreak \"quoted\" ünïcode")}));
                if i % 17 != 5 {
                    b = b.node(&format!("tk_{:04}", (i / 4) % nodes));
                }
                if i % 5 == 0 {
                    b = b.tag("e", &"ab".repeat(32));
                }
                let ev = b.sign(&signers[actor].secret());
                ArchivedRecord { seq: 101 + i * 2, received_at_ms: 1_761_300_000_123 + i * 1000, verified: i % 7 != 0, policy_version: (i % 3 == 0).then(|| format!("sha256:{}", "ab".repeat(32))), event: ev }
            })
            .collect()
    }

    fn info(rs: &[ArchivedRecord]) -> SegmentInfo {
        SegmentInfo::of(7, rs, "sha256:policy")
    }

    fn manifest(rs: &[ArchivedRecord], bytes: &[u8]) -> ArchiveManifest {
        let i = info(rs);
        ArchiveManifest {
            manifest_version: MANIFEST_VERSION,
            segment_id: segment_id(7),
            segment_no: 7,
            format: FORMAT.into(),
            format_version: FORMAT_VERSION,
            writer: Some(pinned_settings()),
            data_key: "arc-0000000007.parquet".into(),
            sha256: crate::retention::sink::sha256_hex(bytes),
            bytes: bytes.len() as u64,
            count: i.count,
            first_seq: i.first_seq,
            last_seq: i.last_seq,
            seq_ranges: vec![],
            nodes: vec![],
            project: None,
            policy_hash: i.policy_hash,
            verification: "bip340".into(),
            created_at_ms: 0,
            store_head: 0,
        }
    }

    #[test]
    fn round_trip_is_frame_exact_and_matches_jsonl() {
        let rs = records(3000, 40);
        let f = ParquetV1;
        let bytes = f.encode(&rs, &info(&rs)).unwrap();
        let back = f.decode(&bytes).unwrap();
        assert_eq!(back, rs);
        // the same events through jsonl give identical frames
        let jsonl = JsonlFormat.decode(&JsonlFormat.encode(&rs, &info(&rs)).unwrap()).unwrap();
        assert_eq!(back.len(), jsonl.len());
        for ((p, j), r) in back.iter().zip(&jsonl).zip(&rs) {
            assert_eq!(p.frame(), j.frame());
            assert_eq!(p.frame(), r.frame());
        }
        f.check(&bytes, &info(&rs)).unwrap();
        f.verify_object(&bytes, &back).unwrap();
        assert!(bytes.len() < JsonlFormat.encode(&rs, &info(&rs)).unwrap().len());
        // a single row group, pages of DATA_PAGE_ROW_LIMIT rows, the page index on every column
        let md = footer(&bytes).unwrap();
        assert_eq!(md.num_row_groups(), 1);
        let data = Bytes::from(bytes.clone());
        let meta = ArrowReaderMetadata::load(&data, options(PageIndexPolicy::Required)).unwrap();
        let pi = meta.metadata().page_index_for_row_group(0);
        for (c, name) in COLUMNS.iter().enumerate() {
            assert!(pi.column_index(c).is_some(), "{name}");
            let locs = pi.page_locations(c).unwrap();
            assert_eq!(locs.len(), 3000usize.div_ceil(DATA_PAGE_ROW_LIMIT), "{name}");
        }
        // writer version 2: every data page is a v2 page; only type/node/project have a dictionary page
        {
            use parquet::column::page::Page;
            use parquet::file::reader::{FileReader, SerializedFileReader};
            let r = SerializedFileReader::new(data.clone()).unwrap();
            let rg = r.get_row_group(0).unwrap();
            for (c, name) in COLUMNS.iter().enumerate() {
                let (mut v2, mut dict) = (0, 0);
                for p in rg.get_column_page_reader(c).unwrap() {
                    match p.unwrap() {
                        Page::DataPageV2 { .. } => v2 += 1,
                        Page::DictionaryPage { .. } => dict += 1,
                        other => panic!("{name}: unexpected page {:?}", other.page_type()),
                    }
                }
                assert_eq!((v2, dict), (3000usize.div_ceil(DATA_PAGE_ROW_LIMIT), is_dictionary(c) as usize), "{name}");
            }
        }
        // the extracted columns read back as written (a query over them sees the events)
        let r = ParquetRecordBatchReaderBuilder::try_new_with_options(data, options(PageIndexPolicy::Skip)).unwrap().build().unwrap();
        let mut rows = 0;
        for b in r {
            let b = b.unwrap();
            let ty = b.column(TYPE).as_dictionary::<Int32Type>();
            assert_eq!(ty.values().len(), 1, "one distinct type: the dictionary holds it once");
            rows += b.num_rows();
        }
        assert_eq!(rows, 3000);
    }

    #[test]
    fn written_twice_is_byte_identical() {
        let rs = records(2500, 30);
        let a = ParquetV1.encode(&rs, &info(&rs)).unwrap();
        let b = ParquetV1.encode(&rs.clone(), &info(&rs)).unwrap();
        assert_eq!(crate::retention::sink::sha256_hex(&a), crate::retention::sink::sha256_hex(&b));
        assert_eq!(a, b);
        // the footer carries no library build string
        assert!(!a.windows(10).any(|w| w == b"parquet-rs"));
        // and the bytes depend on the segment info
        let mut other = info(&rs);
        other.policy_hash = "sha256:other".into();
        assert_ne!(ParquetV1.encode(&rs, &other).unwrap(), a);
    }

    #[test]
    fn manifest_and_settings_check_rejects_mismatches() {
        let rs = records(500, 10);
        let f = ParquetV1;
        let bytes = f.encode(&rs, &info(&rs)).unwrap();
        let m = manifest(&rs, &bytes);
        crate::retention::format::check_object(&f, &m, &bytes).unwrap();
        // the manifest disagrees with the file's key-value metadata
        let reject = |m: &ArchiveManifest, bytes: &[u8], why: &str| {
            let e = crate::retention::format::check_object(&f, m, bytes).expect_err(why);
            assert!(matches!(e, RetentionError::Format(_)), "{why}: {e}");
        };
        for (field, edit) in [
            ("segment id", Box::new(|m: &mut ArchiveManifest| m.segment_id = segment_id(8)) as Box<dyn Fn(&mut ArchiveManifest)>),
            ("policy hash", Box::new(|m: &mut ArchiveManifest| m.policy_hash = "sha256:other".into())),
            ("first seq", Box::new(|m: &mut ArchiveManifest| m.first_seq += 1)),
            ("last seq", Box::new(|m: &mut ArchiveManifest| m.last_seq -= 1)),
            ("count", Box::new(|m: &mut ArchiveManifest| m.count -= 1)),
            ("format version", Box::new(|m: &mut ArchiveManifest| m.format_version = 2)),
            ("format", Box::new(|m: &mut ArchiveManifest| m.format = "jsonl".into())),
            ("writer settings: level", Box::new(|m: &mut ArchiveManifest| m.writer.as_mut().unwrap().compression_level = 9)),
            ("writer settings: absent", Box::new(|m: &mut ArchiveManifest| m.writer = None)),
        ] {
            let mut bad = m.clone();
            edit(&mut bad);
            reject(&bad, &bytes, field);
        }
        // files written with settings outside the pinned set
        let base = || writer_properties(&info(&rs));
        let variants: Vec<(&str, WriterProperties)> = vec![
            ("default created_by", base().into_builder().set_created_by(parquet::file::properties::DEFAULT_CREATED_BY.into()).build()),
            ("writer version 1", base().into_builder().set_writer_version(WriterVersion::PARQUET_1_0).build()),
            ("uncompressed", base().into_builder().set_compression(Compression::UNCOMPRESSED).build()),
            ("chunk statistics only", base().into_builder().set_statistics_enabled(EnabledStatistics::Chunk).build()),
            ("no sort order", base().into_builder().set_sorting_columns(None).build()),
            ("dictionary everywhere", base().into_builder().set_dictionary_enabled(true).build()),
            ("two row groups", base().into_builder().set_max_row_group_row_count(Some(300)).build()),
            ("extra key", base().into_builder().set_key_value_metadata(Some({
                let mut kv = key_values(&info(&rs));
                kv.push(KeyValue::new("extra".into(), "1".to_string()));
                kv
            })).build()),
        ];
        for (why, props) in variants {
            let other = write_with(&rs, props).unwrap();
            assert_eq!(f.decode(&other).unwrap(), rs, "{why}: still a readable file");
            let mut m2 = m.clone();
            m2.sha256 = crate::retention::sink::sha256_hex(&other);
            m2.bytes = other.len() as u64;
            reject(&m2, &other, why);
        }
        assert!(f.check(b"not parquet", &info(&rs)).is_err());
        assert!(f.check(&bytes[..bytes.len() - 1], &info(&rs)).is_err());
    }

    #[test]
    fn encode_refuses_what_v1_cannot_hold() {
        let rs = records(4, 2);
        let mut bad = rs.clone();
        bad[1].event.sig = "placeholder:unsigned-test-event".into();
        assert!(ParquetV1.encode(&bad, &info(&bad)).is_err(), "a placeholder signature does not fit 64 bytes");
        let mut unsorted = rs.clone();
        unsorted.swap(0, 1);
        assert!(ParquetV1.encode(&unsorted, &info(&rs)).is_err());
        assert!(ParquetV1.encode(&[], &info(&[])).is_err());
        let mut wrong = info(&rs);
        wrong.count += 1;
        assert!(ParquetV1.encode(&rs, &wrong).is_err());
    }

    #[test]
    fn by_node_reads_prune_and_agree() {
        let rs = records(10_000, 600);
        let bytes = Bytes::from(ParquetV1.encode(&rs, &info(&rs)).unwrap());
        for node in ["tk_0000", "tk_0042", "tk_0599"] {
            let want: Vec<ArchivedRecord> = rs.iter().filter(|r| r.event.node_id() == Some(node)).cloned().collect();
            assert!(!want.is_empty());
            let (pruned, ps) = ParquetV1.read_node(&bytes, node, NodeRead::Pruned).unwrap();
            let (filtered, fs) = ParquetV1.read_node(&bytes, node, NodeRead::ColumnFilter).unwrap();
            assert_eq!(pruned, want, "{node}");
            assert_eq!(filtered, want, "{node}");
            assert_eq!(ParquetV1.decode_node(&bytes, node).unwrap().unwrap(), want);
            assert_eq!(ps.node_pages, 10_000usize.div_ceil(DATA_PAGE_ROW_LIMIT), "{ps:?}");
            assert!(ps.node_pages_selected < ps.node_pages, "the page index prunes: {ps:?}");
            assert!(ps.rows_selected < fs.rows_selected, "{ps:?} vs {fs:?}");
            assert_eq!((ps.rows_matched, fs.rows_matched), (want.len(), want.len()));
        }
        // a node outside the row group's min/max is rejected by the statistics alone
        let (none, s) = ParquetV1.read_node(&bytes, "tk_9999", NodeRead::Pruned).unwrap();
        assert!(none.is_empty());
        assert_eq!((s.row_groups, s.row_groups_skipped, s.rows_selected), (1, 1, 0));
        assert!(ParquetV1.read_node(&bytes, "tk_9999", NodeRead::ColumnFilter).unwrap().0.is_empty());
    }
}
