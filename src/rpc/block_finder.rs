//! Block lookup helpers.
//!
//! * [`BlockFinder`] — locate a committed block by id or view.
//! * [`BlockFinderOnFile`] — the file-system implementation.
//! * [`BlockFinderByView`] — page through the per-view index.
//! * [`ViewIndexEntry`] — one row of a [`crate::data::ViewIndexPage`].
//!
//! These read the on-disk layout: one JSON file per block
//! under the consensus directory, and one text index file per view under
//! `<consensus>/index/` containing `consensus_block_id,business_block_id`.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use crate::data::BlockProposalResult;
use crate::error::{BlockChainError, Result};
use serde::{Deserialize, Serialize};

/// Find committed blocks.
pub trait BlockFinder {
    /// Find a committed block by its id.
    fn find_block_by_id(&self, block_id: &str) -> Option<BlockProposalResult>;
    /// Find a committed block by its view number.
    fn find_block_by_view(&self, view_number: i64) -> Option<BlockProposalResult>;
}

/// A committed-block finder backed by the consensus directory.
pub struct BlockFinderOnFile {
    consensus_dir: PathBuf,
}

impl BlockFinderOnFile {
    /// Construct a finder rooted at the consensus directory.
    pub fn new(consensus_dir: impl Into<PathBuf>) -> Self {
        BlockFinderOnFile {
            consensus_dir: consensus_dir.into(),
        }
    }

    fn read_result(path: &Path) -> Option<BlockProposalResult> {
        let json = fs::read_to_string(path).ok()?;
        BlockProposalResult::from_json(&json).ok()
    }
}

impl BlockFinder for BlockFinderOnFile {
    fn find_block_by_id(&self, block_id: &str) -> Option<BlockProposalResult> {
        let path = self.consensus_dir.join(block_id);
        if path.is_file() {
            Self::read_result(&path)
        } else {
            None
        }
    }

    fn find_block_by_view(&self, view_number: i64) -> Option<BlockProposalResult> {
        let entries = fs::read_dir(&self.consensus_dir).ok()?;
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            if let Some(file_name) = path.file_name().and_then(|n| n.to_str()) {
                if let Some(result) = self.find_block_by_id(file_name) {
                    if result
                        .block_header
                        .as_ref()
                        .map(|h| h.view_number == view_number)
                        .unwrap_or(false)
                    {
                        return Some(result);
                    }
                }
            }
        }
        None
    }
}

/// Page through the per-view block index.
pub struct BlockFinderByView {
    consensus_dir: PathBuf,
    block_index_dir: PathBuf,
}

impl BlockFinderByView {
    /// Construct from the consensus directory and its index sub-directory.
    pub fn new(consensus_dir: impl Into<PathBuf>, block_index_dir: impl Into<PathBuf>) -> Self {
        BlockFinderByView {
            consensus_dir: consensus_dir.into(),
            block_index_dir: block_index_dir.into(),
        }
    }

    /// All blocks whose view numbers fall within `[start, end]`.
    pub fn find_block_by_view_range(
        &self,
        start_view_number: i64,
        end_view_number: i64,
    ) -> Vec<BlockProposalResult> {
        self.find_block_by_view_range_paged(start_view_number, end_view_number, 0, i64::MAX)
    }

    /// A zero-based page of blocks in `[start, end]`, in filename order.
    ///
    /// Returns an error if `page_number` is negative or `page_size` is not positive.
    pub fn find_block_by_view_range_paged(
        &self,
        start_view_number: i64,
        end_view_number: i64,
        page_number: i64,
        page_size: i64,
    ) -> Vec<BlockProposalResult> {
        let checked = self.try_find_block_by_view_range_paged(
            start_view_number,
            end_view_number,
            page_number,
            page_size,
        );
        checked.unwrap_or_default()
    }

    /// Fallible variant of [`find_block_by_view_range_paged`].
    pub fn try_find_block_by_view_range_paged(
        &self,
        start_view_number: i64,
        end_view_number: i64,
        page_number: i64,
        page_size: i64,
    ) -> Result<Vec<BlockProposalResult>> {
        if page_number < 0 || page_size <= 0 {
            return Err(BlockChainError::io_msg(
                "pageNumber must be non-negative and pageSize must be positive",
            ));
        }
        let mut results = Vec::new();
        let mut current = start_view_number + (page_size * page_number);
        let mut loop_count = 0i64;
        while loop_count < page_size && current <= end_view_number {
            loop_count += 1;
            let index_file = self.block_index_dir.join(current.to_string());
            if index_file.is_file() {
                if let Ok(index_contents) = fs::read_to_string(&index_file) {
                    // The index file is "consensus_block_id,business_block_id".
                    let consensus_block_id = index_contents.split(',').next().unwrap_or("").trim();
                    if !consensus_block_id.is_empty() {
                        let result_file = self.consensus_dir.join(consensus_block_id);
                        if result_file.is_file() {
                            if let Ok(json) = fs::read_to_string(&result_file) {
                                if let Ok(result) = BlockProposalResult::from_json(&json) {
                                    results.push(result);
                                }
                            }
                        }
                    }
                }
            }
            current += 1;
        }
        Ok(results)
    }
}

/// One row of a view-index page.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "ViewIndexEntryWire", into = "ViewIndexEntryWire")]
pub struct ViewIndexEntry {
    /// The view number, as a decimal string.
    pub view_number: String,
    /// The consensus block id.
    pub consensus_block_id: String,
    /// The business block id.
    pub business_block_id: String,
}

impl ViewIndexEntry {
    /// Construct an entry.
    pub fn new(
        view_number: impl Into<String>,
        consensus_block_id: impl Into<String>,
        business_block_id: impl Into<String>,
    ) -> Self {
        ViewIndexEntry {
            view_number: view_number.into(),
            consensus_block_id: consensus_block_id.into(),
            business_block_id: business_block_id.into(),
        }
    }

    /// The view number parsed as an integer.
    pub fn view_number_i64(&self) -> Option<i64> {
        self.view_number.trim().parse().ok()
    }

    /// The full JSON rendering.
    pub fn to_json_value(&self) -> serde_json::Value {
        serde_json::to_value(self).expect("view index entry serializes")
    }
}

/// Wire layout of a view-index entry: members alphabetically.
#[derive(Serialize, Deserialize)]
struct ViewIndexEntryWire {
    #[serde(rename = "business_block_id", default)]
    business_block_id: String,
    #[serde(rename = "consensus_block_id", default)]
    consensus_block_id: String,
    #[serde(rename = "view_number", default)]
    view_number: String,
}

impl From<ViewIndexEntryWire> for ViewIndexEntry {
    fn from(wire: ViewIndexEntryWire) -> Self {
        ViewIndexEntry {
            view_number: wire.view_number,
            consensus_block_id: wire.consensus_block_id,
            business_block_id: wire.business_block_id,
        }
    }
}

impl From<ViewIndexEntry> for ViewIndexEntryWire {
    fn from(entry: ViewIndexEntry) -> Self {
        ViewIndexEntryWire {
            business_block_id: entry.business_block_id,
            consensus_block_id: entry.consensus_block_id,
            view_number: entry.view_number,
        }
    }
}

/// Sort helper: order entries numerically by view number.
pub fn sort_entries_by_view(entries: &mut [ViewIndexEntry]) {
    entries.sort_by_key(|e| e.view_number_i64().unwrap_or(i64::MAX));
}

/// Read a per-view index file and split it into `(consensus, business)` ids.
///
/// Returns `None` when the file does not contain exactly two non-blank,
/// newline-free fields.
pub fn parse_index_file(contents: &str) -> Option<(String, String)> {
    let stripped = contents.trim();
    let parts: Vec<&str> = stripped.split(',').collect();
    if parts.len() != 2 {
        return None;
    }
    let a = parts[0];
    let b = parts[1];
    if a.trim().is_empty()
        || b.trim().is_empty()
        || a.contains('\n')
        || a.contains('\r')
        || b.contains('\n')
        || b.contains('\r')
    {
        return None;
    }
    Some((a.trim().to_string(), b.trim().to_string()))
}

/// Collect the numeric view numbers present in an index directory.
pub fn index_view_numbers(index_dir: &Path) -> BTreeMap<i64, PathBuf> {
    let mut map = BTreeMap::new();
    if let Ok(entries) = fs::read_dir(index_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                if let Ok(view) = name.parse::<i64>() {
                    map.insert(view, path);
                }
            }
        }
    }
    map
}
